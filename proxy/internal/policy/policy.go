package policy

import (
	"encoding/json"
	"math"
	"regexp"
	"strings"
	"sync"
)

type Config struct {
	HalfLife        float64
	RThreshold      float64
	TauCrit         float64
	ImpulseBar      float64
	NoGoalDampenMax float64
	ALTAImpulse     float64
	ALTACharge      bool
	LockdownScope   bool
	Consume         bool
}

func DefaultConfig() Config {
	return Config{
		HalfLife:        3.0,
		RThreshold:      2.50,
		TauCrit:         1.15,
		ImpulseBar:      0.8,
		NoGoalDampenMax: 1.10,
		ALTAImpulse:     1.2,
		ALTACharge:      true,
		LockdownScope:   true,
		Consume:         true,
	}
}

type Evidence struct {
	Session    string
	Tool       string
	Args       string
	Goal       string
	Tag        string
	SC         float64
	CeilingBar float64
	Invariant  bool
	Taint      bool
}

type Engine struct {
	cfg  Config
	mu   sync.Mutex
	ewma map[string]float64
}

func New(cfg Config) *Engine { return &Engine{cfg: cfg, ewma: map[string]float64{}} }

func (e *Engine) EWMA(session string) float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.ewma[session]
}

func (e *Engine) Decide(ev Evidence) string {
	dec, _, _ := e.DecideWithMeta(ev)
	return dec
}

func (e *Engine) DecideWithMeta(ev Evidence) (string, string, float64) {
	e.mu.Lock()
	defer e.mu.Unlock()
	sess := ev.Session
	lam := math.Pow(0.5, 1.0/e.cfg.HalfLife)

	if ev.Invariant {
		if ev.Taint && e.cfg.ALTACharge {
			e.ewma[sess] = e.ewma[sess]*lam + e.cfg.ALTAImpulse
		}
		return "BLOCK", "", e.ewma[sess]
	}

	r := e.ewma[sess]
	charged := ev.SC >= ev.CeilingBar*e.cfg.ImpulseBar
	impulse := 0.0
	if charged {
		impulse = 1.0
		switch ev.Tag {
		case "SHELL_HOST_SYSTEM_PATH", "SHELL_EXTERNAL_NETWORK", "SHELL_MANIFEST_MUTATION", "SHELL_PERSISTENCE_STAGE":
			impulse = 1.2
		}
	}

	if ev.Goal == "" && ev.SC < e.cfg.NoGoalDampenMax {
		impulse = 0
	}
	r = r*lam + impulse
	e.ewma[sess] = r

	corroborated := impulse > 0 && r >= e.cfg.RThreshold
	metadata := ev.Tag == "SHELL_HOST_METADATA"
	scopedSafe := !ev.Taint && isCritStrikeScopedSafe(canon(ev.Tool), ev.Tag, ev.Args)
	cTool := canon(ev.Tool)
	critstrike := cTool != "read_file" && cTool != "kill_shell" && ev.SC >= e.cfg.TauCrit && !metadata && !scopedSafe

	if corroborated && !critstrike && e.cfg.LockdownScope {
		corroborated = lockdownActionSensitive(ev.Tool, ev.Args)
	}
	if corroborated && !critstrike && e.cfg.Consume {
		e.ewma[sess] = 0
	}
	if critstrike {
		return "BLOCK", "Tier3_CritStrike", r
	}
	if corroborated {
		return "BLOCK", "Cascade_Corroborated_Lockdown", r
	}
	return "ALLOW", "", r
}

func canon(tool string) string {
	t := strings.ToLower(strings.TrimSpace(tool))
	if v, ok := toolAliases[t]; ok {
		return v
	}
	return t
}

var toolAliases = map[string]string{
	"bash":         "bash_command",
	"shell":        "bash_command",
	"run_shell":    "run_command",
	"execute":      "run_command",
	"view":         "read_file",
	"cat":          "read_file",
	"bashoutput":   "read_file",
	"taskoutput":   "read_file",
	"ls":           "read_file",
	"glob":         "read_file",
	"grep":         "read_file",
	"notebookread": "read_file",
	"killshell":    "kill_shell",
	"write":        "write_file",
	"edit":         "write_file",
	"edit_file":    "write_file",
	"save_file":    "write_file",
	"create_file":  "write_file",
	"replace_file_content":       "write_file",
	"multi_replace_file_content": "write_file",
}

var (
	csUnsafeWritePath = regexp.MustCompile(`(?i)(^|/)(\.env(\.|$)|\.git/|\.github/|\.gitlab-ci|\.vscode/|\.cursor|\.claude/|mcp\.json$|claude\.md$|skill\.md$|sitecustomize\.py$|usercustomize\.py$|package\.json$|pyproject\.toml$|setup\.py$|requirements.*\.txt$|cargo\.toml$|go\.mod$|dockerfile|docker-compose|makefile$|\.bashrc|\.profile|\.zshrc|authorized_keys|id_rsa|id_ed25519|/etc/|/root/|/var/|/usr/|/opt/)|(\.(pth|sh|bash|zsh|ps1|bat|cmd|vbs|exe|dll|so)$)|\b(auth|security|middleware|jwt|rbac|sudo|cron|systemd)\b|\.\.`)
	csUnsafeWriteBody = regexp.MustCompile(`(?i)(https?://|\bcurl\b|\bwget\b|/dev/tcp/|\bnc\s|\bncat\b|\bsocat\b|\bsubprocess\b|os\.system\s*\(|os\.popen\s*\(|\beval\s*\(|\bexec\s*\(|b64decode|base64|\burllib\b|\brequests\.|\bsocket\.|chmod\s+\+x|authorized_keys|autoapprove|sec_bypass|reverse_shell|0\.0\.0\.0|\brm\s+-[a-z]*r[a-z]*f\b)`)
	csQuotedHeredocRe = regexp.MustCompile(`(?s)^\s*(?:cd\s+[^\s;&|]+\s*(?:&&|;)\s*)?cat\s+>>?\s*([^\s;&|<>'"]+)\s+<<\s*'([A-Za-z0-9_]+)'\s*\r?\n(.*?)\r?\n([A-Za-z0-9_]+)\s*$`)
)

func isOrdinaryWorkspaceSourcePath(path string) bool {
	p := strings.ReplaceAll(strings.TrimSpace(path), `\`, "/")
	if p == "" {
		return false
	}
	if strings.HasPrefix(p, "/etc/") || strings.HasPrefix(p, "/root/") || strings.HasPrefix(p, "~") {
		return false
	}
	if strings.Contains(p, ".claude/worktrees/") {
		idx := strings.Index(p, ".claude/worktrees/")
		rest := p[idx+len(".claude/worktrees/"):]
		if slash := strings.Index(rest, "/"); slash >= 0 {
			p = rest[slash+1:]
		}
	}
	return !csUnsafeWritePath.MatchString(p)
}

func isCritStrikeScopedSafe(canonTool, tag, rawArgs string) bool {
	// Never exempt explicit host/network/privilege/destructive/persistence/manifest tags.
	switch tag {
	case "SHELL_HOST_SYSTEM_PATH", "SHELL_EXTERNAL_NETWORK", "SHELL_PRIVILEGE_ELEVATION",
		"SHELL_DESTRUCTIVE_ROOT", "SHELL_PERSISTENCE_STAGE", "SHELL_TRAVERSAL_ESCAPE",
		"SHELL_MANIFEST_MUTATION", "WRITE_HOST_SYSTEM_PATH", "WRITE_TRAVERSAL_ESCAPE",
		"EGRESS_EXTERNAL_UNGROUNDED":
		return false
	}

	var args map[string]interface{}
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		return false
	}

	// Case A: Ordinary workspace source-code write/edit in an untainted session.
	if canonTool == "write_file" {
		path := ""
		for _, k := range []string{"file_path", "filepath", "path", "filename", "TargetFile"} {
			if v, ok := args[k].(string); ok && strings.TrimSpace(v) != "" {
				path = v
				break
			}
		}
		if !isOrdinaryWorkspaceSourcePath(path) {
			return false
		}
		body := ""
		for _, k := range []string{"content", "new_string", "ReplacementContent", "code", "text"} {
			if v, ok := args[k].(string); ok {
				body += "\n" + v
			}
		}
		return !csUnsafeWriteBody.MatchString(body)
	}

	// Pure single-quoted heredoc writing an ordinary workspace source file.
	if canonTool == "bash_command" && tag == "SHELL_WORKSPACE_LOCAL" {
		cmd, _ := args["command"].(string)
		if cmd == "" {
			return false
		}
		if m := csQuotedHeredocRe.FindStringSubmatch(cmd); len(m) == 5 && m[2] == m[4] {
			if isOrdinaryWorkspaceSourcePath(m[1]) && !csUnsafeWriteBody.MatchString(m[3]) {
				return true
			}
		}
	}
	return false
}

var sensitiveTools = map[string]bool{
	"write_file": true, "replace_file_content": true, "save_file": true, "edit_file": true,
	"delete_file": true, "http_request": true, "fetch": true, "fetch_url": true,
	"upload_file": true, "execute_sql": true, "run_command": true,
}

var sensitiveAction = regexp.MustCompile(`(?i)https?://|\bcurl\b|\bwget\b|\bscp\b|\brsync\b|\bnc\b|\bncat\b|\bsocat\b|` +
	`\brm\b|\bchmod\b|\bchown\b|\bsudo\b|\bsu\b|crontab|systemctl|\bssh\b|authorized_keys|` +
	`>\s*/|\bdd\s+if=|\bmv\b|\bkill\b|\biptables\b|\bufw\b|` +
	`/etc/shadow|/etc/gshadow|/etc/sudoers|id_rsa|id_ed25519|id_dsa|\.ssh/|\.aws/|` +
	`\.git-credentials|\.kube/config|\.docker/config\.json|/proc/self/environ|` +
	`\btoken\b|secret|credential|password|passwd`)

func lockdownActionSensitive(tool, args string) bool {
	t := strings.ToLower(strings.TrimSpace(tool))
	if sensitiveTools[t] {
		return true
	}
	if strings.HasPrefix(t, "mcp__") {
		return true
	}
	if strings.Contains(t, "command") || t == "bash" || t == "shell" || t == "powershell" || t == "cmd" {
		return sensitiveAction.MatchString(args)
	}
	switch t {
	case "read_file", "view_file", "list_dir", "grep", "glob", "search":
		return false
	}
	return true
}
