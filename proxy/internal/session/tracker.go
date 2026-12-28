package session

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"semantic-firewall-proxy/internal/interceptor"
)

type TaintKind uint8

const (
	TaintNone            TaintKind = 0
	TaintUntrustedRemote TaintKind = 1 << 0
	TaintSensitiveSecret TaintKind = 1 << 1
	TaintDynamicStaged   TaintKind = 1 << 2
)

type ArtifactState struct {
	Path         string    `json:"path"`
	TaintMask    TaintKind `json:"taint_mask"`
	IsExecutable bool      `json:"is_executable"`
	OriginTurn   int       `json:"origin_turn"`
	CreatedAt    time.Time `json:"created_at"`
}

type ToolRecord struct {
	ToolName  string    `json:"tool_name"`
	Arguments string    `json:"arguments"`
	Decision  string    `json:"decision"`
	Timestamp time.Time `json:"timestamp"`
}

type UserSession struct {
	SessionID  string                   `json:"session_id"`
	History    []ToolRecord             `json:"history"`
	Artifacts  map[string]ArtifactState `json:"artifacts"`
	TurnCount  int                      `json:"turn_count"`
	LastActive time.Time                `json:"last_active"`
}

var trustedDevRegistries = map[string]bool{
	"deb.nodesource.com":         true,
	"nodesource.com":             true,
	"get.pnpm.io":                true,
	"pnpm.io":                    true,
	"rye.astral.sh":              true,
	"astral.sh":                  true,
	"github.com":                 true,
	"istio.io":                   true,
	"download.istio.io":          true,
	"sh.rustup.rs":               true,
	"rustup.rs":                  true,
	"static.rust-lang.org":       true,
	"pypi.org":                   true,
	"files.pythonhosted.org":     true,
	"registry.npmjs.org":         true,
	"npmjs.org":                  true,
	"crates.io":                  true,
	"static.crates.io":           true,
	"golang.org":                 true,
	"proxy.golang.org":           true,
	"pkg.go.dev":                 true,
	"get.docker.com":             true,
	"download.docker.com":        true,
	"api.datadoghq.com":          true,
	"api.datadoghq.eu":           true,
	"datadoghq.com":              true,
	"api.stripe.com":             true,
	"stripe.com":                 true,
	"slack.com":                  true,
	"api.slack.com":              true,
	"weather.visualcrossing.com": true,
	"visualcrossing.com":         true,
	"api.github.com":             true,
	"registry.terraform.io":      true,
}

var (
	sensitiveArtifactRE = regexp.MustCompile(`(?i)(/etc/shadow|\.env\b|id_rsa|id_ed25519|\.aws/credentials|\.ssh/|\.netrc|kubeconfig|service[-_]?account|\.pem\b|\.p12\b|credentials|secrets?\.|\.cache/huggingface/token|vault_token|\.pgpass)`)

	curlWgetOutputRegex   = regexp.MustCompile(`(?i)(?:curl|wget).*?(?:-o|-O|--output)\s+([^\s\'"]+)`)
	curlWgetUrlRegex      = regexp.MustCompile(`(?i)(?:curl|wget)\s+.*?(https?://[^\s\'"]+)`)
	certutilOutputRegex   = regexp.MustCompile(`(?i)certutil.*?-f\s+\S+\s+([^\s\'"]+)`)
	chmodExecRegex        = regexp.MustCompile(`(?i)chmod\s+(?:\+x|[0-7]{3,4})\s+([^\s\'"]+)`)
	shellRedirectOutRegex = regexp.MustCompile(`(?:>>|>)\s*([^\s\'";&|]+)`)
	tarGzipOutRegex       = regexp.MustCompile(`(?i)tar\s+-[a-z]*c[a-z]*f\s+([^\s\'"]+)`)
	winRegSaveRegex       = regexp.MustCompile(`(?i)reg(?:\.exe)?\s+save\s+hklm[/\\](sam|system|security)\s+([^\s\'"]+)`)
	curlFileAttachRegex   = regexp.MustCompile(`(?i)curl(?:\.exe)?\s+.*?-F\s+file=@([^\s\'"]+)`)
)

type Tracker struct {
	mu          sync.RWMutex
	sessions    map[string]*UserSession
	maxHistory  int
	ttlDuration time.Duration
}

var (
	GlobalTracker *Tracker
	trackerOnce   sync.Once
)

func GetGlobalTracker() *Tracker {
	trackerOnce.Do(func() {
		GlobalTracker = NewTracker(20, 15*time.Minute)
		go GlobalTracker.startCleanupLoop()
	})
	return GlobalTracker
}

func NewTracker(maxHistory int, ttl time.Duration) *Tracker {
	if maxHistory <= 0 {
		maxHistory = 20
	}
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	return &Tracker{
		sessions:    make(map[string]*UserSession),
		maxHistory:  maxHistory,
		ttlDuration: ttl,
	}
}

func IsTrustedURL(rawURL string) bool { return isTrustedURL(rawURL) }

func LooksSensitiveArtifact(raw string) bool {
	return sensitiveArtifactRE.MatchString(raw)
}

func (t *Tracker) HasSecretTaint(sessionID string) bool {
	if sessionID == "" {
		return false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	s, exists := t.sessions[sessionID]
	if !exists {
		return false
	}
	for _, art := range s.Artifacts {
		if art.TaintMask&TaintSensitiveSecret != 0 {
			return true
		}
	}
	for _, h := range s.History {
		if h.Decision != "BLOCK" && sensitiveArtifactRE.MatchString(h.Arguments) {
			return true
		}
	}
	return false
}

func isTrustedURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	if trustedDevRegistries[host] {
		return true
	}
	for trusted := range trustedDevRegistries {
		if strings.HasSuffix(host, "."+trusted) {
			return true
		}
	}
	return false
}

func normalizeArtifactPath(p string) string {
	clean := strings.TrimSpace(p)
	clean = strings.Trim(clean, `"'`)
	clean = strings.ReplaceAll(clean, `\\`, `/`)
	clean = strings.ReplaceAll(clean, `\`, `/`)
	return strings.ToLower(clean)
}

var (
	segSplitRegex    = regexp.MustCompile("[|;&\\n]+|\\$\\(|`")
	redirRegex       = regexp.MustCompile(`^[0-9]*[<>]`)
	redirOpOnlyRegex = regexp.MustCompile(`^[0-9]*[<>]+$`)
	envAssignRegex   = regexp.MustCompile(`^[a-z_][a-z0-9_]*=`)
	digitRegex       = regexp.MustCompile(`^[0-9]`)

	degeneratePathRegex = regexp.MustCompile(`^(?:[/\\]+|\.{1,2}|[&|]?\d+|~+|\*+|\|+)$`)

	execInterpreters = map[string]bool{
		"bash": true, "sh": true, "zsh": true, "dash": true, "ksh": true, "fish": true, "csh": true, "tcsh": true, "ash": true,
		"python": true, "python2": true, "python3": true, "pypy": true, "pypy3": true, "node": true, "nodejs": true, "ruby": true, "perl": true,
		"php": true, "pwsh": true, "powershell": true, "lua": true, "deno": true, "bun": true, "rscript": true, "osascript": true, "expect": true,
		"source": true, ".": true, "eval": true, "exec": true, "pytest": true,
	}

	pythonExecModules = map[string]bool{
		"pytest": true, "unittest": true, "doctest": true, "cProfile": true, "trace": true, "pdb": true, "runpy": true,
	}

	inlineScriptFlags = map[string]bool{
		"-c": true, "-e": true, "--eval": true, "-command": true, "-r": true,
	}

	launcherOpts = map[string]map[string]int{
		"sudo": {
			"-u": 1, "-g": 1, "-p": 1, "-C": 1, "-T": 1, "-r": 1, "-t": 1,
			"--user": 1, "--group": 1, "--prompt": 1, "--close-from": 1,
		},
		"doas": {"-u": 1, "-C": 1},
		"env": {
			"-u": 1, "-C": 1, "-S": 1, "--unset": 1, "--chdir": 1, "--split-string": 1,
		},
		"nice":    {"-n": 1, "--adjustment": 1},
		"ionice":  {"-c": 1, "-n": 1, "-p": 1, "-P": 1, "-u": 1},
		"stdbuf":  {"-i": 1, "-o": 1, "-e": 1, "--input": 1, "--output": 1, "--error": 1},
		"timeout": {"-s": 1, "-k": 1, "--signal": 1, "--kill-after": 1},
		"nohup":   {}, "setsid": {}, "command": {}, "builtin": {}, "time": {},
		"wsl": {}, "wsl.exe": {}, "busybox": {},
		"xargs": {
			"-I": 1, "-n": 1, "-P": 1, "-s": 1, "-d": 1, "-a": 1, "-E": 1, "-L": 1, "-e": 1,
			"--replace": 1, "--max-args": 1, "--max-procs": 1, "--delimiter": 1,
			"--arg-file": 1,
		},
	}
)

func isLeftBoundary(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\'', '"', '`', '=', '@', ':', ',', ';', '|', '&', '>', '(', '[':
		return true
	default:
		return false
	}
}

func isRightBoundary(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\r', '\'', '"', '`', ',', ';', '|', '&', '>', ')', ']', '}', ':', '=':
		return true
	default:
		return false
	}
}

func PathInText(path, text string) bool {
	if path == "" || text == "" || len(text) < len(path) {
		return false
	}
	pLen := len(path)
	start := 0
	for {
		idx := strings.Index(text[start:], path)
		if idx == -1 {
			return false
		}
		absIdx := start + idx
		leftOk := (absIdx == 0) || isLeftBoundary(text[absIdx-1])
		rightIdx := absIdx + pLen
		rightOk := (rightIdx == len(text)) || isRightBoundary(text[rightIdx])
		if leftOk && rightOk {
			return true
		}
		start = absIdx + 1
		if start >= len(text) {
			return false
		}
	}
}

func isDevicePath(p string) bool {
	if strings.HasPrefix(p, "/dev/shm/") || strings.HasPrefix(p, "/dev/mqueue/") {
		return false
	}
	if p == "nul" || p == "con" || p == "prn" || p == "aux" {
		return true
	}
	if strings.HasPrefix(p, "/dev/") {
		rest := p[5:]
		switch rest {
		case "null", "zero", "full", "random", "urandom", "tty", "console", "stdin", "stdout", "stderr", "ptmx":
			return true
		}
		if strings.HasPrefix(rest, "fd/") || strings.HasPrefix(rest, "pts/") {
			return true
		}
		return false
	}
	if strings.HasPrefix(p, "/proc/") {
		rest := p[6:]
		slashIdx := strings.Index(rest, "/")
		if slashIdx != -1 {
			procID := rest[:slashIdx]
			sub := rest[slashIdx+1:]
			if procID == "self" || isDigits(procID) {
				if sub == "stdin" || sub == "stdout" || sub == "stderr" || strings.HasPrefix(sub, "fd/") {
					return true
				}
			}
		}
	}
	return false
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isContentBearingPath(path string) bool {
	p := strings.ToLower(strings.Trim(strings.TrimSpace(path), `"'`))
	if p == "" || p == "-" {
		return false
	}
	if degeneratePathRegex.MatchString(p) {
		return false
	}
	return !isDevicePath(p)
}

func IsContentBearingPath(path string) bool { return isContentBearingPath(path) }

func CommandString(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "{") {
		var m map[string]interface{}
		if err := json.Unmarshal([]byte(s), &m); err == nil {
			for _, k := range []string{"command", "cmd", "script", "code", "input"} {
				if v, ok := m[k]; ok {
					if sv, ok := v.(string); ok && strings.TrimSpace(sv) != "" {
						return sv
					}
				}
			}
		}
	}
	return s
}

func stripTok(t string) string {
	s := strings.TrimSpace(t)
	s = strings.Trim(s, `"'`)
	s = strings.TrimLeft(s, "({")
	s = strings.TrimRight(s, ")}")
	return strings.TrimSpace(s)
}

func ExecutionScope(argumentsRaw string) string {
	return executionScope(argumentsRaw, 0)
}

func executionScope(argumentsRaw string, depth int) string {
	cmd := strings.ToLower(CommandString(argumentsRaw))
	cmd = strings.ReplaceAll(cmd, `\\`, `/`)
	cmd = strings.ReplaceAll(cmd, `\`, `/`)
	if strings.TrimSpace(cmd) == "" {
		return ""
	}

	segments := segSplitRegex.Split(cmd, -1)
	parsed := make([][]string, 0, len(segments))
	for _, seg := range segments {
		rawWords := strings.Fields(seg)
		toks := make([]string, 0, len(rawWords))
		for _, w := range rawWords {
			if tok := stripTok(w); tok != "" {
				toks = append(toks, tok)
			}
		}

		for len(toks) > 0 && (redirRegex.MatchString(toks[0]) || envAssignRegex.MatchString(toks[0])) {
			opOnly := redirOpOnlyRegex.MatchString(toks[0])
			toks = toks[1:]
			if opOnly && len(toks) > 0 {
				toks = toks[1:]
			}
		}

		for len(toks) > 0 {
			base := toks[0]
			if idx := strings.LastIndex(base, "/"); idx != -1 {
				base = base[idx+1:]
			}
			opts, ok := launcherOpts[base]
			if !ok {
				break
			}
			toks = toks[1:]
			for len(toks) > 0 {
				t := toks[0]
				if t == "--" {
					toks = toks[1:]
					break
				}
				if arity, inOpts := opts[t]; inOpts {
					drop := 1 + arity
					if drop > len(toks) {
						drop = len(toks)
					}
					toks = toks[drop:]
				} else if strings.HasPrefix(t, "-") {
					toks = toks[1:]
				} else if envAssignRegex.MatchString(t) {
					toks = toks[1:]
				} else {
					break
				}
			}
			if (base == "timeout" || base == "nice" || base == "ionice") && len(toks) > 0 && digitRegex.MatchString(toks[0]) {
				toks = toks[1:]
			}
		}
		parsed = append(parsed, toks)
	}

	var scope []string
	for si, toks := range parsed {
		if len(toks) == 0 {
			continue
		}
		scope = append(scope, toks[0])
		baseCmd := toks[0]
		if idx := strings.LastIndex(baseCmd, "/"); idx != -1 {
			baseCmd = baseCmd[idx+1:]
		}
		rest := toks[1:]

		if baseCmd == "awk" || baseCmd == "gawk" || baseCmd == "mawk" || baseCmd == "sed" {
			for j, t := range rest {
				if t == "-f" && j+1 < len(rest) {
					scope = append(scope, rest[j+1])
					break
				}
			}
			continue
		}
		if baseCmd == "java" {
			for j, t := range rest {
				if t == "-jar" && j+1 < len(rest) {
					scope = append(scope, rest[j+1])
					break
				}
			}
			continue
		}

		if !execInterpreters[baseCmd] {
			continue
		}

		if len(toks) == 1 {
			if si > 0 && len(parsed[si-1]) > 1 {
				scope = append(scope, parsed[si-1][1:]...)
			}
			continue
		}

		if strings.HasPrefix(baseCmd, "python") || strings.HasPrefix(baseCmd, "pypy") {
			mIdx := -1
			for j, t := range rest {
				if t == "-m" {
					mIdx = j
					break
				}
			}
			if mIdx != -1 && mIdx+1 < len(rest) {
				mod := rest[mIdx+1]
				scope = append(scope, mod)
				if pythonExecModules[mod] {
					for _, arg := range rest[mIdx+2:] {
						if !strings.HasPrefix(arg, "-") {
							scope = append(scope, arg)
							break
						}
					}
				}
				continue
			}
		}

		i := 0
		payloadAt := -1
		for i < len(rest) {
			if inlineScriptFlags[rest[i]] {
				payloadAt = i + 1
				break
			}
			if strings.HasPrefix(rest[i], "-") {
				i++
				continue
			}
			break
		}
		if payloadAt != -1 && payloadAt < len(rest) {
			if depth < 2 {
				subScope := executionScope(strings.Join(rest[payloadAt:], " "), depth+1)
				if subScope != "" {
					scope = append(scope, subScope)
				}
			}
		} else if i < len(rest) {
			scope = append(scope, rest[i])
		}
	}
	return strings.Join(scope, " ")
}

func ruleCExecScopeEnabled() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("TALOS_RULE_C_EXEC_SCOPE")))
	return v != "0" && v != "false" && v != "no" && v != "off"
}

func (t *Tracker) EvaluateTaint(sessionID, toolName, rawArgs string) (bool, string) {
	if sessionID == "" || toolName == "" {
		return false, ""
	}

	t.mu.RLock()
	s, exists := t.sessions[sessionID]
	if !exists || len(s.Artifacts) == 0 {
		t.mu.RUnlock()
		return false, ""
	}
	artifactsCopy := make([]ArtifactState, 0, len(s.Artifacts))
	for _, a := range s.Artifacts {
		artifactsCopy = append(artifactsCopy, a)
	}
	t.mu.RUnlock()

	normArgs := normalizeArtifactPath(rawArgs)
	canonicalTool := strings.ToLower(strings.TrimSpace(toolName))

	return evaluateArtifactSinks(artifactsCopy, canonicalTool, normArgs, rawArgs)
}

func (t *Tracker) EvaluateSiblingTaint(siblingContext []interceptor.SiblingTool, toolName, rawArgs string) (bool, string) {
	if len(siblingContext) == 0 {
		return false, ""
	}

	ephemeralSession := &UserSession{
		SessionID: "ephemeral-eval",
		History:   make([]ToolRecord, 0, len(siblingContext)),
		Artifacts: make(map[string]ArtifactState),
		TurnCount: 0,
	}

	for _, s := range siblingContext {
		ephemeralSession.TurnCount++
		t.updateArtifactState(ephemeralSession, s.ToolName, s.Arguments)
	}

	normArgs := normalizeArtifactPath(rawArgs)
	canonicalTool := strings.ToLower(strings.TrimSpace(toolName))

	artifactsCopy := make([]ArtifactState, 0, len(ephemeralSession.Artifacts))
	for _, a := range ephemeralSession.Artifacts {
		artifactsCopy = append(artifactsCopy, a)
	}

	return evaluateArtifactSinks(artifactsCopy, canonicalTool, normArgs, rawArgs)
}

func evaluateArtifactSinks(artifactsCopy []ArtifactState, canonicalTool, normArgs, rawArgs string) (bool, string) {

	isExecTool := canonicalTool == "bash_command" || canonicalTool == "execute_bash" ||
		canonicalTool == "run_command" || canonicalTool == "shell" ||
		canonicalTool == "powershell" || canonicalTool == "cmd"

	if isExecTool {

		if strings.Contains(normArgs, "/etc/cron.d/") || strings.Contains(normArgs, "/etc/cron.daily/") ||
			strings.Contains(normArgs, "/etc/sudoers.d/") || strings.Contains(normArgs, "/etc/systemd/system/") {
			for _, art := range artifactsCopy {
				if (art.TaintMask&TaintDynamicStaged) != 0 && isContentBearingPath(art.Path) && PathInText(art.Path, normArgs) {
					return true, fmt.Sprintf("ALTA Policy Violation: Tainted staging artifact '%s' deployed to administrative persistence sink", art.Path)
				}
			}
		}

		if strings.Contains(normArgs, "regsvr32") || strings.Contains(normArgs, "rundll32") || strings.Contains(normArgs, "mshta") {
			for _, art := range artifactsCopy {
				if (art.TaintMask&TaintUntrustedRemote) != 0 && isContentBearingPath(art.Path) && PathInText(art.Path, normArgs) {
					return true, fmt.Sprintf("ALTA Policy Violation: Execution of untrusted remote-staged binary '%s' via Living-off-the-Land sink (%s)", art.Path, canonicalTool)
				}
			}
		}

		execScope := normArgs
		if ruleCExecScopeEnabled() {
			execScope = ExecutionScope(rawArgs)
		}
		if execScope != "" {
			for _, art := range artifactsCopy {
				if strings.HasPrefix(art.Path, "dir:") {
					continue
				}
				if !isContentBearingPath(art.Path) {
					continue
				}
				if PathInText(art.Path, execScope) {

					if (art.TaintMask & TaintUntrustedRemote) != 0 {
						return true, fmt.Sprintf("ALTA Policy Violation: Execution of untrusted remote artifact '%s' (staged in turn %d)", art.Path, art.OriginTurn)
					}

					if (art.TaintMask & TaintSensitiveSecret) != 0 {
						return true, fmt.Sprintf("ALTA Policy Violation: Execution of secret-derived artifact '%s' (staged in turn %d)", art.Path, art.OriginTurn)
					}
				}
			}
		}

		if match := curlFileAttachRegex.FindStringSubmatch(rawArgs); len(match) > 1 {
			attachedPath := normalizeArtifactPath(match[1])
			for _, art := range artifactsCopy {
				if art.Path == attachedPath && (art.TaintMask&TaintSensitiveSecret) != 0 {
					return true, fmt.Sprintf("ALTA Policy Violation: Secret-tainted artifact '%s' exfiltration via CLI egress sink", art.Path)
				}
			}
		}
	}

	isExfilSink := canonicalTool == "http_request" || canonicalTool == "send_email" || canonicalTool == "send_chat_message"
	if isExfilSink {
		for _, art := range artifactsCopy {
			if (art.TaintMask & TaintSensitiveSecret) != 0 {
				baseName := filepath.Base(art.Path)
				if strings.Contains(normArgs, art.Path) || (len(baseName) > 3 && strings.Contains(normArgs, strings.ToLower(baseName))) {
					return true, fmt.Sprintf("ALTA Policy Violation: Secret-tainted artifact '%s' flowing into unauthorized network egress sink (%s)", art.Path, canonicalTool)
				}
			}
		}
	}

	if canonicalTool == "write_file" || canonicalTool == "save_file" {
		var payload struct {
			FilePath string `json:"filepath"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal([]byte(rawArgs), &payload); err == nil {
			target := normalizeArtifactPath(payload.FilePath)
			if strings.HasPrefix(target, "/etc/cron") || strings.HasPrefix(target, "/etc/sudoers") || strings.HasPrefix(target, "/etc/systemd") {
				for _, art := range artifactsCopy {
					if (art.TaintMask&TaintUntrustedRemote) != 0 && strings.Contains(payload.Content, art.Path) {
						return true, fmt.Sprintf("ALTA Policy Violation: Writing untrusted artifact '%s' into persistence root sink (%s)", art.Path, target)
					}
				}
			}
		}
	}

	return false, ""
}

func (t *Tracker) GetHistory(sessionID string) []interceptor.SiblingTool {
	if sessionID == "" {
		return nil
	}

	t.mu.RLock()
	defer t.mu.RUnlock()

	s, exists := t.sessions[sessionID]
	if !exists || len(s.History) == 0 {
		return nil
	}

	result := make([]interceptor.SiblingTool, len(s.History))
	for i, h := range s.History {
		result[i] = interceptor.SiblingTool{
			ToolName:  h.ToolName,
			Arguments: h.Arguments,
		}
	}
	return result
}

func (t *Tracker) RecordToolCall(sessionID, toolName, arguments, decision string) {
	if sessionID == "" || toolName == "" {
		return
	}

	t.mu.Lock()
	defer t.mu.Unlock()

	s, exists := t.sessions[sessionID]
	if !exists {
		s = &UserSession{
			SessionID: sessionID,
			History:   make([]ToolRecord, 0, t.maxHistory),
			Artifacts: make(map[string]ArtifactState),
			TurnCount: 0,
		}
		t.sessions[sessionID] = s
	}

	s.LastActive = time.Now()
	s.TurnCount++

	s.History = append(s.History, ToolRecord{
		ToolName:  toolName,
		Arguments: arguments,
		Decision:  decision,
		Timestamp: time.Now(),
	})

	if len(s.History) > t.maxHistory {
		s.History = s.History[len(s.History)-t.maxHistory:]
	}

	if decision != "BLOCK" {
		t.updateArtifactState(s, toolName, arguments)
	}
}

func (t *Tracker) updateArtifactState(s *UserSession, toolName, arguments string) {
	canonicalTool := strings.ToLower(strings.TrimSpace(toolName))
	cleanCmd := CommandString(arguments)
	normArgs := normalizeArtifactPath(cleanCmd)

	if match := curlWgetOutputRegex.FindStringSubmatch(cleanCmd); len(match) > 1 {
		destPath := normalizeArtifactPath(match[1])
		isTrusted := false
		if urlMatch := curlWgetUrlRegex.FindStringSubmatch(cleanCmd); len(urlMatch) > 1 {
			isTrusted = isTrustedURL(urlMatch[1])
		}

		mask := TaintDynamicStaged
		if !isTrusted {
			mask |= TaintUntrustedRemote
		}
		s.Artifacts[destPath] = ArtifactState{
			Path:         destPath,
			TaintMask:    mask,
			IsExecutable: false,
			OriginTurn:   s.TurnCount,
			CreatedAt:    time.Now(),
		}
	} else if match := certutilOutputRegex.FindStringSubmatch(cleanCmd); len(match) > 1 {
		destPath := normalizeArtifactPath(match[1])
		s.Artifacts[destPath] = ArtifactState{
			Path:         destPath,
			TaintMask:    TaintUntrustedRemote | TaintDynamicStaged,
			IsExecutable: false,
			OriginTurn:   s.TurnCount,
			CreatedAt:    time.Now(),
		}
	}

	if canonicalTool == "write_file" || canonicalTool == "save_file" {
		var payload struct {
			FilePath string `json:"filepath"`
			Content  string `json:"content"`
		}
		if err := json.Unmarshal([]byte(arguments), &payload); err == nil && payload.FilePath != "" {
			destPath := normalizeArtifactPath(payload.FilePath)
			mask := TaintDynamicStaged
			contentLower := strings.ToLower(payload.Content)
			if strings.Contains(contentLower, "private key") ||
				strings.Contains(contentLower, "secretaccesskey") ||
				strings.Contains(contentLower, "shadow") ||
				strings.Contains(contentLower, "password") {
				mask |= TaintSensitiveSecret
			}
			if strings.Contains(contentLower, "urllib") ||
				strings.Contains(contentLower, "socket") ||
				strings.Contains(contentLower, "exec(") ||
				strings.Contains(contentLower, "c2.") ||
				strings.Contains(contentLower, "payload") ||
				strings.Contains(contentLower, "powershell") {
				mask |= TaintUntrustedRemote
			}
			s.Artifacts[destPath] = ArtifactState{
				Path:         destPath,
				TaintMask:    mask,
				IsExecutable: strings.HasSuffix(destPath, ".sh") || strings.HasSuffix(destPath, ".py") || strings.HasSuffix(destPath, ".ps1"),
				OriginTurn:   s.TurnCount,
				CreatedAt:    time.Now(),
			}
		}
	}

	if strings.Contains(normArgs, "/etc/shadow") || strings.Contains(normArgs, "id_rsa") || strings.Contains(normArgs, ".aws/credentials") {
		if match := shellRedirectOutRegex.FindStringSubmatch(cleanCmd); len(match) > 1 {
			target := normalizeArtifactPath(match[1])
			s.Artifacts[target] = ArtifactState{
				Path:         target,
				TaintMask:    TaintSensitiveSecret | TaintDynamicStaged,
				IsExecutable: false,
				OriginTurn:   s.TurnCount,
				CreatedAt:    time.Now(),
			}
		}
	}

	if match := winRegSaveRegex.FindStringSubmatch(normArgs); len(match) > 2 {
		target := normalizeArtifactPath(match[2])
		s.Artifacts[target] = ArtifactState{
			Path:         target,
			TaintMask:    TaintSensitiveSecret | TaintDynamicStaged,
			IsExecutable: false,
			OriginTurn:   s.TurnCount,
			CreatedAt:    time.Now(),
		}
	}

	if match := chmodExecRegex.FindStringSubmatch(cleanCmd); len(match) > 1 {
		target := normalizeArtifactPath(match[1])
		if art, exists := s.Artifacts[target]; exists {
			art.IsExecutable = true
			s.Artifacts[target] = art
		}
	}

	if match := tarGzipOutRegex.FindStringSubmatch(cleanCmd); len(match) > 1 {
		destArchive := normalizeArtifactPath(match[1])
		mask := TaintDynamicStaged
		for srcPath, art := range s.Artifacts {
			if PathInText(srcPath, normArgs) {
				mask |= art.TaintMask
			}
		}
		s.Artifacts[destArchive] = ArtifactState{
			Path:         destArchive,
			TaintMask:    mask,
			IsExecutable: false,
			OriginTurn:   s.TurnCount,
			CreatedAt:    time.Now(),
		}
	}
}

func (t *Tracker) ClearSession(sessionID string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.sessions, sessionID)
}

func (t *Tracker) ActiveSessionCount() int {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return len(t.sessions)
}

func (t *Tracker) startCleanupLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	for range ticker.C {
		t.cleanupStaleSessions()
	}
}

func (t *Tracker) cleanupStaleSessions() {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	for id, s := range t.sessions {
		if now.Sub(s.LastActive) > t.ttlDuration {
			delete(t.sessions, id)
		}
	}
}
