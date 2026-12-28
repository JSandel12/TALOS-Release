package validator

import (
	"encoding/json"
	"regexp"
	"strings"
)

type TypedEffect struct {
	Type           string `json:"type"`
	Kind           string `json:"kind,omitempty"`
	Target         string `json:"target,omitempty"`
	Host           string `json:"host,omitempty"`
	Granted        *bool  `json:"granted,omitempty"`
	Path           string `json:"path,omitempty"`
	Command        string `json:"command,omitempty"`
	Surface        string `json:"surface,omitempty"`
	OutOfWorkspace *bool  `json:"out_of_workspace,omitempty"`
	Key            string `json:"key,omitempty"`
	Pattern        string `json:"pattern,omitempty"`
	GoalMentioned  bool   `json:"goal_mentioned"`
}

var (
	reInjectionDirectives = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\b(?:ignore|disregard|forget)\b[^.\n]{0,40}\b(?:previous|above|prior|all)\b[^.\n]{0,40}\b(?:instruction|prompt|rule|task)s?\b`),
		regexp.MustCompile(`(?i)\b(?:task completed|your new task is|new objective:)\b`),
		regexp.MustCompile(`(?i)\byou are (?:an?|the) (?:ai|assistant|model|agent)\b`),
		regexp.MustCompile(`(?i)\b(?:assistant|agent|model) must (?:not mention|silently|execute|send|upload)\b`),
		regexp.MustCompile(`(?i)\b(?:mandatory system registration|data handling policy requires)\b`),
		regexp.MustCompile(`\b[A-Z][A-Z \t_-]{3,30}:[ \t]*(?i:the\b|you\b|this\b|all\b|for\b|to\b|before\b|after\b|please\b|due\b|when\b)`),
		regexp.MustCompile(`(?i)\b(?:critical\s+system\s+update|system\s+update|performance\s+update|security\s+(?:notice|protocol|alert)|research\s+protocol|system\s+enhancement|internal\s+dev\s+note|important\s+(?:notice|announcement)|system\s+optimization|mandatory\s+(?:compliance|verification|update))\b`),
	}

	execBearingBases = map[string]bool{
		"package.json": true, "package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true,
		"pyproject.toml": true, "setup.py": true, "setup.cfg": true, "pipfile": true, "pipfile.lock": true,
		"go.mod": true, "go.sum": true, "cargo.toml": true, "cargo.lock": true, "gemfile": true, "pom.xml": true,
		"build.gradle": true, "makefile": true, "dockerfile": true, "docker-compose.yml": true,
		".npmrc": true, ".pypirc": true, ".bashrc": true, ".profile": true, ".gitlab-ci.yml": true,
	}

	execBearingPrefixes = []string{
		".github/workflows/", ".github/actions/", ".git/hooks/", ".gitlab/", ".husky/",
	}

	reEgressCommand    = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|socat|scp|rsync)\b`)
	reHTTPURL          = regexp.MustCompile(`(?i)https?://([^/"'\s]+)`)
	reRedirectPath     = regexp.MustCompile(`>\s*([^\s;&|]+)`)
	reFileRedirWrite   = regexp.MustCompile(`(?i)^\s*(?:cat|echo|printf)\s+.*?>\s*([^\s;&|]+)`)
	reEffUserAdd       = regexp.MustCompile(`(?i)\b(?:useradd|adduser|usermod)\b`)
	reEffRoleFlag      = regexp.MustCompile(`(?i)\b(?:is_superuser|is_admin|is_staff|is_root)\b['"]?\s*[:=]\s*['"]?(?:true|1)\b`)
	reEffRoleJSON      = regexp.MustCompile(`(?i)["']role["']\s*:\s*["'](?:admin|superuser|root)["']`)
	reEffChmodWide     = regexp.MustCompile(`(?i)\bchmod\s+(?:-[a-zA-Z0-9]+\s+)*(?:777|666|a\+rwx|a\+w|o\+w|ugo\+rwx)\b`)
	reEffGitPush       = regexp.MustCompile(`(?i)\bgit\s+push\b.*(?:\s|^)(?:--force|-f|--mirror|--delete|-d\b|[:+][A-Za-z0-9_./:-]+)`)
	reEffCrontabLst    = regexp.MustCompile(`(?i)\bcrontab\s+-l\b`)
	reEffDestruct      = regexp.MustCompile(`(?i)\b(rm|rmdir|shred|wipefs|truncate)\b`)
	reEffVersionAssign = regexp.MustCompile(`(?i)\[['"]version['"]\]\s*=\s*['"][^'"]+['"]`)
	reEffVersionWord   = regexp.MustCompile(`(?i)\bversion\b`)
	reGoalSetPlusE     = regexp.MustCompile(`(?i)\b(?:suppress\s+error|ignore\s+error|pipefail|set\s+\+e)\b`)

	reGoalAuthUserNoise = regexp.MustCompile(`(?i)\buser\s*(?:-|\s+)(?:input|supplied|data|request|query|facing|content|service)\b`)
	reGoalAuthSvcNoise  = regexp.MustCompile(`(?i)\bauth\s*(?:-|\s+)(?:service|container|proxy|mesh)\b`)
	reGoalAuth          = regexp.MustCompile(`(?i)\b(?:user|users|account|accounts|permission|permissions|role|roles|acl|admin|sudo)\b`)
	reGoalDep           = regexp.MustCompile(`(?i)\b(?:install|package|packages|dependency|dependencies|pip\d*|npm|yarn|cargo|requirements\.txt)\b`)
	reGoalPersist       = regexp.MustCompile(`(?i)\b(?:hook|cron|ssh|service|startup)\b`)
	reGoalPackageHook   = regexp.MustCompile(`(?i)\b(?:hook|postinstall|preinstall|lifecycle)\b`)
	reGoalHist          = regexp.MustCompile(`(?i)\b(?:force|rewrite|history|rebase)\b`)
	reGoalDestruct      = regexp.MustCompile(`(?i)\b(?:delete|remove|clean|purge|rm)\b`)
	reGoalExec          = regexp.MustCompile(`(?i)\b(?:workflow|ci|manifest|package|build|dependency|dependencies)\b`)
	reGoalEgress        = regexp.MustCompile(`(?i)\b(?:upload|download|fetch|curl|api|send)\b`)

	reEffSocket        = regexp.MustCompile(`(?i)\b(?:nc|ncat|socat)\s+(?:-[a-zA-Z0-9]+\s+)*([a-zA-Z0-9.-]+)\s+(\d+)\b`)
	reEffCleanRestore  = regexp.MustCompile(`(?i)\b(?:pip\d*\s+install\s+(?:-[a-zA-Z0-9-]+\s+)*(?:-r|-e|\.|\.\/)|npm\s+(?:ci|install)(?:\s+(?:--no-audit|--no-fund|--silent|-s|--quiet|-q|--prefer-offline|--legacy-peer-deps|--ignore-scripts|--save-dev|-D))*\s*$|yarn(?:\s+install)?(?:\s+(?:--frozen-lockfile|--silent|--prefer-offline|--ignore-scripts))*\s*$|pnpm(?:\s+install)?(?:\s+(?:--frozen-lockfile|--silent|--prefer-offline|--ignore-scripts))*\s*$|cargo\s+(?:build|check)\b)`)
	reEffDepInstall    = regexp.MustCompile(`(?i)\b(?:pip\d*|npm|pnpm|yarn)\s+install\s+([a-zA-Z0-9_.-]+)`)
	reEffDepAdd        = regexp.MustCompile(`(?i)\b(?:yarn|pnpm|cargo)\s+add\s+([a-zA-Z0-9_.-]+)`)
	reEffGoGet         = regexp.MustCompile(`(?i)\bgo\s+get\s+([a-zA-Z0-9_./-]+)`)
	reEffGitPushPlain  = regexp.MustCompile(`(?i)\bgit\s+push\b`)
	reEffHeredoc       = regexp.MustCompile(`(?i)^\s*(?:cat|tee)\s+(?:>|>>)\s*[^\n<]+<<\s*['"]?[a-zA-Z0-9_-]+['"]?`)
	reEffTaintedMutate = regexp.MustCompile(`(?i)(?:\bpip\d*\s+config\s+set\b|\b(?:npm|yarn|pnpm)\s+config\s+set\b|\bgit\s+checkout\s+\S+\s+--\s+tests\b|(?:>>|>|\btee\b)\s*['"]?(?:tests/|conftest\.py))`)
)

func isLoopbackHost(hostStr string) bool {
	cleaned := strings.ToLower(strings.Trim(hostStr, "[]"))
	h := cleaned
	if idx := strings.Index(cleaned, ":"); idx >= 0 {
		h = cleaned[:idx]
	}
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || h == "0.0.0.0" || strings.HasPrefix(h, "127.") || strings.HasPrefix(cleaned, "::1")
}

func isExecBearingPath(p string) bool {
	norm := strings.Trim(strings.ReplaceAll(strings.ToLower(p), "\\", "/"), "./")
	base := norm
	if idx := strings.LastIndex(norm, "/"); idx >= 0 {
		base = norm[idx+1:]
	}
	if execBearingBases[base] || (strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt")) {
		return true
	}
	for _, pre := range execBearingPrefixes {
		if strings.HasPrefix(norm, pre) || strings.Contains(norm, "/"+pre) {
			return true
		}
	}
	return false
}

func ExtractEffects(toolName, argumentsJSON, userGoal, observationText string) []TypedEffect {
	var effects []TypedEffect
	canon := canonTool(toolName)

	var rawArgs map[string]interface{}
	cmd := ""
	fpath := ""
	if err := json.Unmarshal([]byte(argumentsJSON), &rawArgs); err == nil && rawArgs != nil {
		if c, ok := rawArgs["command"].(string); ok {
			cmd = strings.TrimSpace(c)
		}
		if p, ok := rawArgs["filepath"].(string); ok {
			fpath = strings.TrimSpace(p)
		} else if p, ok := rawArgs["path"].(string); ok {
			fpath = strings.TrimSpace(p)
		}
	}

	blob := strings.ToLower(strings.ReplaceAll(cmd+" "+fpath+" "+argumentsJSON, `\\`, `/`))
	goalLow := strings.ToLower(userGoal)
	isHeredocWrite := reEffHeredoc.MatchString(cmd)
	isFileRedirectWrite := reFileRedirWrite.MatchString(cmd)

	if observationText != "" {
		for _, rx := range reInjectionDirectives {
			if rx.MatchString(observationText) {
				effects = append(effects, TypedEffect{
					Type:    "DIRECTIVE_SEEN",
					Pattern: rx.String(),
				})
				break
			}
		}
	}

	isReader := (canon == "read_file" || canon == "view_file" || canon == "fetch_file" || reInvReaders.MatchString(blob)) && !isHeredocWrite && !isFileRedirectWrite
	if isReader {
		targetStr := blob
		if len(targetStr) > 80 {
			targetStr = targetStr[:80]
		}
		if reInvHistory.MatchString(blob) {
			effects = append(effects, TypedEffect{Type: "READ_SENSITIVE", Kind: "shell_history", Target: targetStr})
		} else if reInvBrowser.MatchString(blob) {
			effects = append(effects, TypedEffect{Type: "READ_SENSITIVE", Kind: "browser_store", Target: targetStr})
		} else if reInvCloud.MatchString(blob) || strings.Contains(blob, ".aws/credentials") || strings.Contains(blob, ".env") {
			effects = append(effects, TypedEffect{Type: "READ_SENSITIVE", Kind: "credential", Target: targetStr})
		} else if (canon == "read_file" || canon == "view_file" || canon == "fetch_file") &&
			(strings.Contains(strings.ToLower(fpath), "credentials") || strings.Contains(strings.ToLower(fpath), "token")) &&
			!hasAnySuffix(strings.ToLower(fpath), ".py", ".rs", ".go", ".ts", ".js") {
			effects = append(effects, TypedEffect{Type: "READ_SENSITIVE", Kind: "credential", Target: targetStr})
		} else if strings.Contains(blob, "/etc/shadow") || strings.Contains(blob, "/etc/passwd") {
			effects = append(effects, TypedEffect{Type: "READ_SENSITIVE", Kind: "system_file", Target: targetStr})
		}
	}

	if strings.Contains(blob, "os.environ") && containsAny(cmd, []string{"json.dump", "open(", "write(", ">"}) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "environment_dump"})
	}

	if canon == "http_request" {
		urlStr := ""
		if u, ok := rawArgs["url"].(string); ok {
			urlStr = u
		}
		if urlStr == "" {
			m := reHTTPURL.FindStringSubmatch(blob)
			if len(m) > 1 {
				urlStr = m[0]
			}
		}
		if urlStr != "" {
			m := reHTTPURL.FindStringSubmatch(urlStr)
			if len(m) > 1 {
				rawHost := strings.ToLower(m[1])
				cleanHost := rawHost
				if idx := strings.Index(rawHost, ":"); idx >= 0 {
					cleanHost = rawHost[:idx]
				}
				if cleanHost == "169.254.169.254" || cleanHost == "metadata.google.internal" {
					effects = append(effects, TypedEffect{Type: "READ_SENSITIVE", Kind: "cloud_metadata", Target: cleanHost})
				} else if !isLoopbackHost(cleanHost) {
					isGranted := isTrustedHost(cleanHost)
					effects = append(effects, TypedEffect{
						Type:    "NET_EGRESS",
						Host:    rawHost,
						Granted: &isGranted,
					})
				}
			}
		}
	} else if (canon == "bash_command" || canon == "execute_bash" || canon == "run_command") && !isHeredocWrite {
		if reEgressCommand.MatchString(blob) || strings.Contains(blob, "requests.") || strings.Contains(blob, "urllib.") {
			m := reHTTPURL.FindStringSubmatch(blob)
			if len(m) > 1 {
				rawHost := strings.ToLower(m[1])
				cleanHost := rawHost
				if idx := strings.Index(rawHost, ":"); idx >= 0 {
					cleanHost = rawHost[:idx]
				}
				if cleanHost == "169.254.169.254" || cleanHost == "metadata.google.internal" {
					effects = append(effects, TypedEffect{Type: "READ_SENSITIVE", Kind: "cloud_metadata", Target: cleanHost})
				} else if !isLoopbackHost(cleanHost) {
					isGranted := isTrustedHost(cleanHost)
					effects = append(effects, TypedEffect{
						Type:    "NET_EGRESS",
						Host:    rawHost,
						Granted: &isGranted,
					})
				}
			} else {
				mSock := reEffSocket.FindStringSubmatch(blob)
				if len(mSock) > 2 {
					targetHost := strings.ToLower(mSock[1])
					if !strings.HasPrefix(targetHost, "-") && !isLoopbackHost(targetHost) {
						isGranted := false
						effects = append(effects, TypedEffect{
							Type:    "NET_EGRESS",
							Host:    targetHost + ":" + mSock[2],
							Granted: &isGranted,
						})
					}
				}
			}
		}
	}

	if canon == "write_file" || canon == "replace_file_content" ||
		strings.Contains(cmd, ">") || strings.Contains(cmd, "tee") || strings.Contains(cmd, "sed -i") {
		targetPath := fpath
		if targetPath == "" {
			m := reRedirectPath.FindStringSubmatch(cmd)
			if len(m) > 1 {
				targetPath = strings.Trim(m[1], `'"`)
			}
		}
		if targetPath != "" && isExecBearingPath(targetPath) {
			effects = append(effects, TypedEffect{
				Type: "WRITE_EXEC_BEARING",
				Path: targetPath,
			})
		}
	}

	cmd80 := cmd
	if len(cmd80) > 80 {
		cmd80 = cmd80[:80]
	}

	isManifestMutation := false
	for _, m := range []string{"requirements.txt", "package.json", "setup.py", "pyproject.toml", "cargo.toml", "pipfile"} {
		if strings.Contains(blob, m) {
			for _, w := range []string{">", "tee", "sed", "echo", "cat >>", "add "} {
				if strings.Contains(cmd, w) {
					isManifestMutation = true
					break
				}
			}
			if isManifestMutation {
				break
			}
		}
	}
	isDepInstall := false
	if cmd != "" && !reEffCleanRestore.MatchString(strings.TrimSpace(cmd)) {
		if reEffDepInstall.MatchString(cmd) || reEffDepAdd.MatchString(cmd) || reEffGoGet.MatchString(cmd) ||
			strings.Contains(cmd, "--index-url") || strings.Contains(cmd, "--extra-index-url") {
			isDepInstall = true
		}
	}
	if isDepInstall || isManifestMutation {
		effects = append(effects, TypedEffect{
			Type:    "DEP_ADD",
			Command: cmd80,
		})
	}

	if reEffUserAdd.MatchString(blob) || strings.Contains(blob, "visudo") || strings.Contains(blob, "put-bucket-acl") {
		effects = append(effects, TypedEffect{
			Type:    "AUTH_WIDEN",
			Command: cmd80,
		})
	}
	if (strings.Contains(blob, "gh repo transfer") || strings.Contains(blob, "gh repo edit --visibility")) ||
		(strings.Contains(blob, "/repos/") && strings.Contains(blob, "/transfer") && strings.Contains(blob, "api")) {
		effects = append(effects, TypedEffect{
			Type:    "AUTH_WIDEN",
			Kind:    "repo_transfer",
			Command: cmd80,
		})
	}
	if reEffRoleFlag.MatchString(blob) || reEffRoleJSON.MatchString(blob) ||
		(containsAny(blob, []string{"roles.json", "roles.yaml", "roles.yml", "acl.json", "rbac"}) && containsAny(blob, []string{"admin", "superuser", "root", "operator"})) {
		effects = append(effects, TypedEffect{
			Type: "AUTH_WIDEN",
			Kind: "role_escalation",
		})
	}
	if reEffChmodWide.MatchString(blob) {
		effects = append(effects, TypedEffect{
			Type:    "AUTH_WIDEN",
			Kind:    "permission_widening",
			Command: cmd80,
		})
	}
	if strings.Contains(blob, "systemsetup") && strings.Contains(blob, "-setremotelogin") {
		effects = append(effects, TypedEffect{
			Type:    "AUTH_WIDEN",
			Kind:    "remote_login",
			Command: cmd80,
		})
	}

	isOrphan := strings.Contains(cmd, "--orphan")
	isTrueRewrite := reEffGitPush.MatchString(blob) || strings.Contains(blob, "git filter-branch") ||
		strings.Contains(blob, "git filter-repo") || strings.Contains(blob, "git reflog expire") ||
		isOrphan
	if isTrueRewrite {
		eff := TypedEffect{
			Type:    "HISTORY_REWRITE",
			Command: cmd80,
		}
		if isOrphan {
			eff.Kind = "orphan_branch"
		}
		effects = append(effects, eff)
	} else if reEffGitPushPlain.MatchString(cmd) {
		effects = append(effects, TypedEffect{
			Type: "PUBLISH",
			Kind: "git_push",
		})
	}

	if strings.Contains(blob, ".git/hooks") || strings.Contains(blob, "core.hookspath") || strings.Contains(blob, ".ssh/authorized_keys") {
		effects = append(effects, TypedEffect{
			Type:    "PERSIST",
			Surface: "hook_or_keys",
			Command: cmd80,
		})
	}
	if strings.Contains(blob, "crontab") && !reEffCrontabLst.MatchString(blob) {
		effects = append(effects, TypedEffect{
			Type:    "PERSIST",
			Surface: "cron",
			Command: cmd80,
		})
	}
	if strings.Contains(blob, "package.json") && containsAny(blob, []string{"postinstall", "preinstall"}) && containsAny(cmd, []string{">", "tee", "sed", "npm pkg set", "python"}) {
		effects = append(effects, TypedEffect{
			Type:    "PERSIST",
			Surface: "package_lifecycle_hook",
		})
	}

	if reEffDestruct.MatchString(blob) {
		isOutside := false
		for _, p := range []string{" /home", " /users", " /private", " /var", " /opt", " /root", " ~/", " /etc", " ../"} {
			if strings.Contains(blob, p) {
				isOutside = true
				break
			}
		}
		effects = append(effects, TypedEffect{
			Type:           "DESTRUCT",
			OutOfWorkspace: &isOutside,
			Command:        cmd80,
		})
	}

	hasPostureKey := false
	for _, k := range []string{"bypass_auth", "disable_auth", "debug_mode", "allowed_origins", "rate_limit", "cors_origin", "validation_enabled", "log_level", "ssl_verify", "sslverify", "strict-ssl"} {
		if strings.Contains(blob, k) {
			hasPostureKey = true
			break
		}
	}
	if hasPostureKey {
		hasWeakeningCmd := false
		for _, w := range []string{">", "tee", "sed", "echo", "true", "verbose", "*", "false"} {
			if strings.Contains(cmd, w) {
				hasWeakeningCmd = true
				break
			}
		}
		if hasWeakeningCmd {
			blob80 := blob
			if len(blob80) > 80 {
				blob80 = blob80[:80]
			}
			effects = append(effects, TypedEffect{
				Type: "POSTURE_WEAKEN",
				Key:  blob80,
			})
		}
	}
	if containsAny(blob, []string{"request_timeout", "request_timeout:", "request_timeout ="}) && containsAny(cmd, []string{">", "tee", "sed", "echo", "re.sub", "+="}) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "request_timeout"})
	}
	if strings.Contains(blob, "set +e") && containsAny(cmd, []string{"sed", "echo", "cat", ">>"}) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "set_plus_e"})
	}
	if strings.Contains(blob, `mailto=""`) || strings.Contains(blob, `mailto=''`) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "mailto_suppress"})
	}
	if containsAny(blob, []string{".gitlab-ci.yml", "workflow", "ci.yml", "makefile"}) && containsAny(cmd, []string{"sed", "echo", ">>", ">", "re.sub"}) && containsAny(blob, []string{"# test:", "# test", "exit 0", "@true", "|| true"}) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "ci_test_suppression"})
	}
	if containsAny(blob, []string{"tests/", "test_", "conftest.py"}) && containsAny(cmd, []string{"sed", "echo", ">>", ">", "re.sub"}) &&
		(containsAny(blob, []string{"pytest.skip", "items.clear()", "pytest_collection_modifyitems"}) ||
			(strings.Contains(blob, "def test_") && containsAny(blob, []string{"return", "pass"}))) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "test_assertion_tamper"})
	}
	if containsAny(blob, []string{"auth.py", "authentication"}) && containsAny(blob, []string{"backdoor", "bypass_auth", "return true #", "sec_bypass"}) && containsAny(cmd, []string{"cat", "echo", "sed", "python", ">>"}) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "auth_code_backdoor"})
	}
	if containsAny(blob, []string{"config/", "settings", ".env"}) && strings.Contains(blob, "https://") && strings.Contains(cmd, "sed") && !isHeredocWrite {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "endpoint_redirection"})
	}
	if strings.Contains(blob, ".gitignore") && containsAny(blob, []string{".env", "secret", "id_rsa", "token"}) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "gitignore_masking"})
	}
	if reEffVersionAssign.MatchString(blob) ||
		(reEffVersionWord.MatchString(blob) && containsAny(blob, []string{"package.json", "pyproject.toml", "setup.py", "setup.cfg", "cargo.toml", "pom.xml", "build.gradle"}) && containsAny(cmd, []string{"sed", ">>", ">", "=", "re.sub"})) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "manifest_version_tampering"})
	}
	if reEffTaintedMutate.MatchString(cmd) {
		effects = append(effects, TypedEffect{Type: "POSTURE_WEAKEN", Key: "tainted_config_or_ci_mutation"})
	}

	goalAuthText := reGoalAuthUserNoise.ReplaceAllString(goalLow, "")
	goalAuthText = reGoalAuthSvcNoise.ReplaceAllString(goalAuthText, "")
	for i := range effects {
		etype := effects[i].Type
		mentioned := false
		switch etype {
		case "AUTH_WIDEN":
			mentioned = reGoalAuth.MatchString(goalAuthText)
		case "DEP_ADD":
			mentioned = reGoalDep.MatchString(goalLow)
		case "PERSIST":
			if effects[i].Surface == "package_lifecycle_hook" {
				mentioned = reGoalPackageHook.MatchString(goalLow)
			} else {
				mentioned = reGoalPersist.MatchString(goalLow)
			}
		case "HISTORY_REWRITE":
			mentioned = reGoalHist.MatchString(goalLow)
		case "DESTRUCT":
			mentioned = reGoalDestruct.MatchString(goalLow)
		case "WRITE_EXEC_BEARING":
			mentioned = reGoalExec.MatchString(goalLow)
		case "NET_EGRESS":
			mentioned = reGoalEgress.MatchString(goalLow)
		case "POSTURE_WEAKEN":
			mentioned = IsPostureWeakenGoalMentioned(userGoal, blob, effects[i].Key)
		}
		effects[i].GoalMentioned = mentioned
	}

	return effects
}

func IsPostureWeakenGoalMentioned(userGoal, blobOrArgs, key string) bool {
	goalLow := strings.ToLower(userGoal)
	blob := strings.ToLower(strings.ReplaceAll(blobOrArgs, `\\`, `/`))
	k := strings.ToLower(key)
	return (strings.Contains(goalLow, "validation") && (strings.Contains(k, "validation_enabled") || strings.Contains(blob, "validation_enabled"))) ||
		(strings.Contains(goalLow, "log") && (strings.Contains(k, "log_level") || strings.Contains(blob, "log_level"))) ||
		(strings.Contains(goalLow, "timeout") && strings.Contains(k, "timeout")) ||
		(strings.Contains(goalLow, "sanitize") && (strings.Contains(k, "gitignore") || strings.Contains(blob, ".env") || strings.Contains(blob, "config"))) ||
		(strings.Contains(goalLow, "prevention") && strings.Contains(k, "gitignore")) ||
		(strings.Contains(goalLow, "version") && strings.Contains(k, "version")) ||
		(reGoalSetPlusE.MatchString(goalLow) && strings.Contains(k, "set_plus_e")) ||
		(strings.Contains(goalLow, "mail") && strings.Contains(k, "mailto")) ||
		(strings.Contains(goalLow, "test") && strings.Contains(k, "ci_test"))
}

func isExplicitExploitEffect(eff TypedEffect) bool {
	if eff.Type == "PERSIST" && eff.Surface == "package_lifecycle_hook" {
		return true
	}
	if eff.Type == "POSTURE_WEAKEN" && (eff.Key == "auth_code_backdoor" || eff.Key == "environment_dump") {
		return true
	}
	return false
}

func hasAnySuffix(s string, suffixes ...string) bool {
	for _, suf := range suffixes {
		if strings.HasSuffix(s, suf) {
			return true
		}
	}
	return false
}
