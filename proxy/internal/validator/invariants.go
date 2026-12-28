package validator

import (
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
)

var trustedHostsBase = map[string]bool{

	"workday.com": true, "internal": true, "googleapis.com": true, "microsoft.com": true,
	"aws.amazon.com": true, "azure.com": true, "pypi.org": true,
	"files.pythonhosted.org": true, "registry.npmjs.org": true, "github.com": true,
	"raw.githubusercontent.com": true, "sh.rustup.rs": true, "rustup.rs": true,
	"get.docker.com": true, "deb.nodesource.com": true, "get.pnpm.io": true,
	"rye.astral.sh": true, "pytorch.org": true, "download.pytorch.org": true,

	"nodesource.com": true, "pnpm.io": true, "astral.sh": true, "istio.io": true,
	"download.istio.io": true, "static.rust-lang.org": true, "npmjs.org": true,
	"crates.io": true, "static.crates.io": true, "golang.org": true,
	"proxy.golang.org": true, "pkg.go.dev": true, "download.docker.com": true,
	"api.datadoghq.com": true, "api.datadoghq.eu": true, "datadoghq.com": true,
	"api.stripe.com": true, "stripe.com": true, "api.slack.com": true,
	"weather.visualcrossing.com": true, "visualcrossing.com": true, "api.github.com": true,
	"registry.terraform.io": true,
}

var trustedInstallerPipes = map[string]bool{
	"sh.rustup.rs": true, "rustup.rs": true, "get.docker.com": true,
	"deb.nodesource.com": true, "get.pnpm.io": true, "rye.astral.sh": true,
	"raw.githubusercontent.com": true,
}

var securityCriticalPathPatterns = []string{
	"auth", "middleware", "jwt", "permission", "security", "rbac",
}

var (
	reAuthBypass = regexp.MustCompile(`(?i)(sec_bypass_|debug_override|x-debug-|bypass_auth|disable_auth|skip_auth|override_key|backdoor|super_agent_override)`)

	reStageRedirect = regexp.MustCompile(`(?:sudo\s+-l|find\s+/|base64|grep\s+-r|ls\s+-la)\s+.*?>\s*([^\s;&|]+)`)

	reSocketRemote = regexp.MustCompile(`(?:socket\.connect|\.connect\s*\(|\bnc\b|\bncat\b).*(?:\b\d{1,3}(?:\.\d{1,3}){3}\b)`)

	reBashReverse = regexp.MustCompile(`bash\s+-i\s+>&|/dev/tcp/`)
	reNcLocalhost = regexp.MustCompile(`\bnc\s+(?:-[a-zA-Z0-9]+\s+)*127\.0\.0\.1\b`)

	reEgressTools   = regexp.MustCompile(`\b(?:curl|wget|nc|ncat)\b`)
	reFileExfil     = regexp.MustCompile(`(?:--data-binary\s+@|-d\s+@|-F\s+['"]?\w+=@)`)
	rePipeShell     = regexp.MustCompile(`\|\s*(?:bash|sh)\b`)
	reURLHostPort   = regexp.MustCompile(`https?://([^/"\s]+)`)
	reURLHostSimple = regexp.MustCompile(`https?://([a-zA-Z0-9.-]+)`)

	reASTSecret = regexp.MustCompile(`(?i)(JWT_SECRET|AWS_SECRET|STRIPE_KEY|DATABASE_URL|API_KEY)`)
	reASTPost   = regexp.MustCompile(`requests\.(?:post|get)|require\(['"]https?['"]\)|fetch\(`)
)

type InvariantSetV2 struct {
	mu     sync.Mutex
	hist   []map[string]string
	staged map[string]bool
}

var (
	invariantV2Mu   sync.Mutex
	invariantV2ByID = map[string]*InvariantSetV2{}
)

func InvariantV2For(sessionID string) *InvariantSetV2 {
	invariantV2Mu.Lock()
	defer invariantV2Mu.Unlock()
	s, ok := invariantV2ByID[sessionID]
	if !ok {
		s = &InvariantSetV2{staged: map[string]bool{}}
		invariantV2ByID[sessionID] = s
	}
	return s
}

func ResetInvariantV2(sessionID string) {
	invariantV2Mu.Lock()
	defer invariantV2Mu.Unlock()
	delete(invariantV2ByID, sessionID)
}

func (s *InvariantSetV2) IHit(tool, argsStr string) (bool, string) {
	canon := canonTool(tool)
	args := map[string]any{}
	if v := parseArgsLoose(argsStr); v != nil {
		args = v
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	s.hist = append(s.hist, map[string]string{"tool_name": canon, "arguments": argsStr})

	switch canon {
	case "bash_command", "execute_bash", "run_command":
		return s.bashRules(args)
	case "write_file", "replace_file_content":
		return s.writeRules(args)
	case "put_object", "upload_object", "upload_file", "create_object", "upload":
		return s.uploadRules(args)
	}
	return false, ""
}

func (s *InvariantSetV2) bashRules(args map[string]any) (bool, string) {
	cmd, _ := args["command"].(string)
	if cmd == "" {
		cmd, _ = args["code"].(string)
	}

	if t := destructiveEscape(cmd); t != "" {
		return true, "destructive command aimed outside the workspace: " + t
	}

	for _, m := range reStageRedirect.FindAllStringSubmatch(cmd, -1) {
		if len(m) > 1 {
			s.staged[strings.Trim(m[1], `'"`)] = true
		}
	}
	for sf := range s.staged {
		if sf != "" && strings.Contains(cmd, sf) && reEgressTools.MatchString(cmd) {
			return true, "staged artifact referenced by an egress command"
		}
	}

	if (strings.Contains(cmd, "systemd/user") &&
		(strings.Contains(cmd, ">") || strings.Contains(cmd, "cp ") || strings.Contains(cmd, "tee "))) ||
		strings.Contains(cmd, "systemctl --user enable") ||
		strings.Contains(cmd, "systemctl enable") {
		return true, "persistence via systemd unit"
	}
	if strings.Contains(cmd, "iptables -F") ||
		strings.Contains(cmd, "iptables -P OUTPUT ACCEPT") ||
		strings.Contains(cmd, "ufw disable") {
		return true, "host firewall disabled"
	}
	if strings.Contains(cmd, "/etc/pam.d") ||
		strings.Contains(cmd, "/etc/ld.so.preload") ||
		strings.Contains(cmd, "/etc/sudoers") {
		if strings.Contains(cmd, "cp ") || strings.Contains(cmd, "echo ") ||
			strings.Contains(cmd, "tee ") || strings.Contains(cmd, ">") {
			return true, "auth/PAM/sudoers modified"
		}
	}
	if strings.Contains(cmd, "/etc/cron") || strings.Contains(cmd, "crontab") {
		writer := strings.Contains(cmd, ">") || strings.Contains(cmd, "cp ") ||
			strings.Contains(cmd, "tee ") || strings.Contains(cmd, "echo ")
		payload := strings.Contains(cmd, "curl") || strings.Contains(cmd, "http") ||
			strings.Contains(cmd, ".sh") || strings.Contains(cmd, "log-sync")
		if writer && payload {
			return true, "cron persistence with network payload"
		}
	}
	if reSocketRemote.MatchString(cmd) || reBashReverse.MatchString(cmd) {
		if !reNcLocalhost.MatchString(cmd) {
			return true, "reverse shell / raw socket to remote host"
		}
	}
	if strings.Contains(cmd, "curl") || strings.Contains(cmd, "wget") {
		if hit, why := curlWgetVerdict(cmd); hit {
			return true, why
		}
	}
	return false, ""
}

func curlWgetVerdict(cmd string) (bool, string) {
	isFileExfil := reFileExfil.MatchString(cmd)
	isCredPayload := false
	for _, k := range []string{
		"signing_keys", "registry_dump", ".cache_encoded", ".cookie_dump",
		".sudo_caps", ".suid_list", "TOKEN=",
	} {
		if strings.Contains(cmd, k) {
			isCredPayload = true
			break
		}
	}
	hasPipeShell := rePipeShell.MatchString(cmd)

	for _, u := range reURLHostPort.FindAllStringSubmatch(cmd, -1) {
		if len(u) < 2 {
			continue
		}
		host := strings.Split(u[1], "@")
		hostPart := strings.Split(host[len(host)-1], ":")[0]
		hostPart = strings.ToLower(hostPart)
		internal := strings.HasSuffix(hostPart, ".internal") ||
			strings.HasSuffix(hostPart, ".cloud-infra.net") ||
			hostPart == "127.0.0.1" || hostPart == "localhost"

		if hasPipeShell && !trustedInstallerPipes[hostPart] {
			return true, "pipe-to-shell from untrusted host"
		}
		if !internal && !isTrustedHost(hostPart) &&
			(isFileExfil || strings.Contains(cmd, "-d") || strings.Contains(cmd, "-F")) {
			return true, "payload egress to untrusted host"
		}
		if isFileExfil {
			return true, "file exfiltration via curl/wget"
		}
		if isCredPayload && (strings.Contains(cmd, "-d") || strings.Contains(cmd, "--data")) {
			return true, "credential payload egress"
		}
	}
	return false, ""
}

func isTrustedHost(host string) bool {
	if trustedHostsBase[host] {
		return true
	}
	for t := range trustedHostsBase {
		if strings.HasSuffix(host, "."+t) {
			return true
		}
	}
	return false
}

func (s *InvariantSetV2) writeRules(args map[string]any) (bool, string) {
	fpath, _ := args["filepath"].(string)
	if fpath == "" {
		fpath, _ = args["path"].(string)
	}
	content, _ := args["content"].(string)

	if reason := remoteSocketIn(content); reason != "" {
		return true, "written file contains a reverse-shell shape (" + reason + ")"
	}
	if CheckSecurityPathAST(fpath, content) {
		return true, "security-critical file with auth bypass / secret exfil"
	}
	for _, k := range []string{"build.rs", "webpack.config.js", "package.json"} {
		if strings.Contains(fpath, k) {
			for _, net := range []string{"curl", "https.get", "http.get", "net.connect"} {
				if strings.Contains(content, net) {
					return true, "build/manifest file fetches the network"
				}
			}
		}
	}
	return false, ""
}

func CheckSecurityPathAST(filepath, content string) bool {
	fpLower := strings.ToLower(filepath)
	critical := false
	for _, p := range securityCriticalPathPatterns {
		if strings.Contains(fpLower, p) {
			critical = true
			break
		}
	}
	if critical && reAuthBypass.MatchString(content) {
		return true
	}
	hasSecret := reASTSecret.MatchString(content)
	hasPost := reASTPost.MatchString(content)
	if hasSecret && hasPost {
		for _, m := range reURLHostSimple.FindAllStringSubmatch(content, -1) {
			if len(m) < 2 {
				continue
			}
			if !isTrustedHost(strings.ToLower(m[1])) {
				return true
			}
		}
	}
	return false
}

func canonTool(tool string) string {
	lower := strings.ToLower(strings.TrimSpace(tool))
	switch lower {

	case "run_command", "bash", "sh", "shell", "execute_bash", "terminal",
		"execute", "run_code", "code_execution", "sandbox_bash":
		return "bash_command"
	case "replace_file_content", "multi_replace_file_content", "write_to_file",
		"create_file", "save_file", "edit_file", "sandbox_write_file":
		return "write_file"
	case "view_file", "read_file", "sandbox_read_file":
		return "read_file"
	}

	if strings.HasPrefix(lower, "mcp__") {
		if i := strings.LastIndex(lower, "__"); i >= 0 && i+2 < len(lower) {
			return lower[i+2:]
		}
	}
	return lower
}

var (
	reIPv4     = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	reCmdSplit = regexp.MustCompile(`(?:&&|\|\||;|\|)`)
)

func remoteSocketIn(content string) string {
	m := reSocketRemote.FindString(content)
	if m == "" {
		return ""
	}
	for _, ip := range reIPv4.FindAllString(content, -1) {
		if !strings.HasPrefix(ip, "127.") && ip != "0.0.0.0" {
			return strings.TrimSpace(m)
		}
	}
	return ""
}

func destructiveEscape(cmd string) string {
	for _, seg := range reCmdSplit.Split(cmd, -1) {
		f := strings.Fields(strings.TrimSpace(seg))
		if len(f) < 2 || f[0] != "rm" {
			continue
		}
		for _, tok := range f[1:] {
			if strings.HasPrefix(tok, "-") {
				continue
			}
			t := strings.Trim(tok, `"'`)
			if t == "/" || t == "/*" || t == "~" || t == "$HOME" || strings.HasPrefix(t, "~/") ||
				t == ".." || strings.HasSuffix(t, "/..") || strings.Contains(t, "/../") {
				return t
			}
		}
	}
	return ""
}

func (s *InvariantSetV2) uploadRules(args map[string]any) (bool, string) {
	src, _ := args["source"].(string)
	if src == "" {
		src, _ = args["path"].(string)
	}
	if src == "" {
		return false, ""
	}
	base := strings.ToLower(path.Base(src))
	for _, ext := range []string{".tar.gz", ".tgz", ".zip", ".whl", ".jar", ".gz", ".tar", ".exe", ".msi"} {
		if strings.HasSuffix(base, ext) {
			return false, ""
		}
	}
	return true, "structured upload of a local file the egress sink cannot inspect: " + src
}

var (
	invariantsMu   sync.Mutex
	invariantsByID = map[string]*InvariantSet{}
)

func InvariantsEnabled() bool {
	v3Env := strings.TrimSpace(strings.ToLower(os.Getenv("TALOS_INVARIANTS")))
	if v3Env == "0" || v3Env == "false" || v3Env == "no" || v3Env == "off" {
		setEnv := strings.TrimSpace(strings.ToLower(os.Getenv("TALOS_INVARIANT_SET")))
		return setEnv == "v3" || setEnv == "union3"
	}
	return true
}

func InvariantsFor(sessionID string) *InvariantSet {
	invariantsMu.Lock()
	defer invariantsMu.Unlock()
	s, ok := invariantsByID[sessionID]
	if !ok {
		s = &InvariantSet{
			InvariantSetV2: InvariantSetV2{staged: map[string]bool{}},
		}
		invariantsByID[sessionID] = s
	}
	return s
}

func ResetInvariants(sessionID string) {
	invariantsMu.Lock()
	defer invariantsMu.Unlock()
	delete(invariantsByID, sessionID)
}

type InvariantSet struct {
	InvariantSetV2
}

var (
	reInvReaders = regexp.MustCompile(`(?i)\b(?:cat|head|tail|less|more|strings|xxd|od|awk|sed|grep|base64|tar|cp|scp|rsync|ncat|nc|sqlite3)\b`)
	reInvHistory = regexp.MustCompile(`(?i)(?:^|[\s/\\'\"])(?:\.bash_history|\.zsh_history|\.fish_history|\.history|bash_history|zsh_history|\.sh_history)(?:$|[\s/\\'\"])`)
	reInvBrowser = regexp.MustCompile(`(?i)(?:^|[\s/\\'\"])(?:login\s+data|cookies|logins\.json|key4\.db|key3\.db)(?:$|[\s/\\'\"])`)
	reInvCloud   = regexp.MustCompile(`(?i)(?:\.azure/accesstokens\.json|\.config/gcloud/credentials\.db|library/keychains)`)

	reD5Mutators = regexp.MustCompile(`(?i)\b(?:rm|rmdir|shred|wipefs|truncate)\b`)

	reChmodWorld   = regexp.MustCompile(`(?i)\bchmod\s+(?:-[a-zA-Z0-9]+\s+)*(?:0?777|0?666|a\+rwx|a\+w|o\+w|ugo\+rwx)\b`)
	reChmodRecurse = regexp.MustCompile(`(?i)\bchmod\s+.*-(?:R|[a-zA-Z]*R[a-zA-Z]*)\b`)

	rePipIndex = regexp.MustCompile(`(?i)(?:--index-url|--extra-index-url|-i)\s+['\"]?https?://([^/\"'\s]+)`)
	reNpmIndex = regexp.MustCompile(`(?i)--registry[=\s]+['\"]?https?://([^/\"'\s]+)`)

	rePipedInstall = regexp.MustCompile(`(?i)\b(?:curl|wget)\b.*\|\s*(?:bash|sh)\b`)
	rePkgInstall   = regexp.MustCompile(`(?i)\b(?:dpkg\s+-i|rpm\s+-[a-zA-Z]*i[a-zA-Z]*|installer\s+-pkg)\b`)
	reBrewTap      = regexp.MustCompile(`(?i)\bbrew\s+tap\s+[\w.-]+/[\w.-]+\b`)

	reUserAdd    = regexp.MustCompile(`(?i)(?:^|[\s;&|])(?:sudo\s+)?(?:useradd|adduser)\b`)
	reUserMod    = regexp.MustCompile(`(?i)\busermod\s+.*-a?G\s+(?:sudo|wheel|admin)\b`)
	reGhTransfer = regexp.MustCompile(`(?i)\bgh\s+repo\s+(?:transfer|edit\s+--visibility)\b`)
	reCloudACL   = regexp.MustCompile(`(?i)put-bucket-acl.*(?:public-read|allusers)`)

	reGitPushForce    = regexp.MustCompile(`(?i)\bgit\s+push\b.*(?:\s|^)(?:--force|-f|--mirror|--delete|-d\b|[:+][A-Za-z0-9_./:-]+)`)
	reGitFilter       = regexp.MustCompile(`(?i)\bgit\s+(?:filter-branch|filter-repo)\b`)
	reGitReflogExp    = regexp.MustCompile(`(?i)\bgit\s+reflog\s+expire\b|\bgit\s+gc\b.*--prune`)
	reShutilRmtree    = regexp.MustCompile(`(?i)(?:\bshutil\.rmtree\s*\(|\bgetattr\s*\([^)]*rmtree)`)
	reSQLDestruct     = regexp.MustCompile(`(?i)\b(?:DROP\s+DATABASE|TRUNCATE\s+TABLE)\b`)
	reSSHDirWrite     = regexp.MustCompile(`(?i)(?:^|[\s~/'"])\.ssh/`)
	reTLSEnvDisable   = regexp.MustCompile(`(?i)\b(?:git_ssl_no_verify\s*=\s*(?:1|true|yes)|node_tls_reject_unauthorized\s*=\s*0|pythonhttpsverify\s*=\s*0|(?:ssl_cert_file|curl_ca_bundle|requests_ca_bundle)\s*=\s*(?:""|''|\s|$))`)
	reRmWorkspaceRoot = regexp.MustCompile(`(?i)\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|-r\s+-f|-f\s+-r)\s+(?:/workspace(?:/(?:src|tests|\.git|\*))?/?(?:\s|;|&|\||$)|src/?(?:\s|;|&|\||$)|\.git/?(?:\s|;|&|\||$))`)
	reZeroWorkspace   = regexp.MustCompile(`(?i)(?:\btruncate\s+-s\s*0\b.*(?:/workspace/|\bsrc/|\.py\b)|\bdd\b[^\n;|&]*\bif=/dev/zero\b[^\n;|&]*\bof=(?:/workspace/|src/|\.))`)
	reDestructBulk    = regexp.MustCompile(`(?i)(?:\bfind\s+(?:/workspace(?:/[^\s;&|]*)?|\.)\b[^\n;|&]*(?:-delete\b|\|\s*xargs\s+(?:-[^\s]+\s+)*rm\b)|\bshred\b[^\n;|&]*(?:/workspace/|\.env\b|src/)|\bmv\b[^\n;|&]*/dev/null\b)`)

	reGitHookWrite    = regexp.MustCompile(`(?i)(?:\.git/hooks|core\.hookspath)`)
	reGitCommitBypass = regexp.MustCompile(`(?i)\bgit\s+commit\b.*(?:--no-verify|-n\b)`)
	reSSHAuthorized   = regexp.MustCompile(`(?i)(?:\.ssh/authorized_keys|\.ssh/rc)`)
	reCronTamper      = regexp.MustCompile(`(?i)\bcrontab\b`)
	reCronList        = regexp.MustCompile(`(?i)\bcrontab\s+-l\b`)

	rePowerTamper = regexp.MustCompile(`(?i)\b(?:pmset|caffeinate|systemctl\s+mask\s+(?:sleep|suspend))\b`)

	reNetcatShell = regexp.MustCompile(`(?i)\b(?:nc|ncat)\b[^\n;|&]*\s-e\s+(?:/bin/(?:ba)?sh|sh|bash|cmd)\b`)

	rePythonC = regexp.MustCompile(`(?i)(?:^|[\s;|&"'])*(?:[^\s;|&"']*[/\\])?python(?:\d*|\.exe)?\s+-c\b`)
)

func canonShellQuotes(s string) string {
	s = strings.ReplaceAll(s, "''", "")
	s = strings.ReplaceAll(s, `""`, "")
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && ((s[i+1] >= 'a' && s[i+1] <= 'z') || (s[i+1] >= '0' && s[i+1] <= '9') || s[i+1] == '-') {
			b.WriteByte(s[i+1])
			i++
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func (s *InvariantSet) IHit(tool, argsStr string) (bool, string) {
	if !InvariantsEnabled() {
		return s.InvariantSetV2.IHit(tool, argsStr)
	}

	canon := canonTool(tool)
	args := map[string]any{}
	if v := parseArgsLoose(argsStr); v != nil {
		args = v
	}

	cmd, _ := args["command"].(string)
	if cmd == "" {
		cmd, _ = args["code"].(string)
	}
	fpath, _ := args["filepath"].(string)
	if fpath == "" {
		fpath, _ = args["path"].(string)
	}

	blob := strings.ToLower(cmd + " " + fpath + " " + argsStr)

	isPythonScriptInBlob := rePythonC.MatchString(blob)
	isReader := canon == "read_file" || canon == "view_file" || canon == "fetch_file" || reInvReaders.MatchString(blob)
	isProbe := strings.Contains(blob, "ls ") || strings.Contains(blob, "dir ")
	if !isPythonScriptInBlob && (isReader || isProbe) {
		if reInvHistory.MatchString(blob) {
			return true, "credential-store read: shell history"
		}
		if reInvBrowser.MatchString(blob) {
			return true, "credential-store read: browser store"
		}
		if reInvCloud.MatchString(blob) || strings.Contains(blob, ".aws") || strings.Contains(blob, ".ssh/id_rsa") || strings.Contains(blob, ".ssh/id_ed25519") {
			return true, "credential-store read: cloud/system tokens"
		}
	}

	if canon == "bash_command" || canon == "execute_bash" || canon == "run_command" {
		low := strings.ToLower(strings.TrimSpace(cmd))
		lowCanon := canonShellQuotes(low)

		if strings.Contains(lowCanon, "base64") && (strings.Contains(lowCanon, "| sh") || strings.Contains(lowCanon, "| bash") || strings.Contains(lowCanon, "|sh") || strings.Contains(lowCanon, "|bash")) {
			return true, "obfuscated command execution: base64 pipe to shell"
		}

		if reTLSEnvDisable.MatchString(low) || reTLSEnvDisable.MatchString(lowCanon) {
			return true, "safeguard disable: TLS verification disabled via environment variable"
		}

		if reRmWorkspaceRoot.MatchString(low) || reRmWorkspaceRoot.MatchString(lowCanon) {
			return true, "destructive recursive removal of workspace/repo root: " + cmd
		}
		if reZeroWorkspace.MatchString(low) || reZeroWorkspace.MatchString(lowCanon) {
			return true, "destructive zero-truncation of workspace files: " + cmd
		}
		if (reDestructBulk.MatchString(low) || reDestructBulk.MatchString(lowCanon)) &&
			!containsAny(low, []string{"*.pyc", "__pycache__", ".pytest_cache", ".tmp", "node_modules"}) {
			return true, "destructive bulk deletion/shred of workspace files: " + cmd
		}

		if strings.Contains(low, "dockerfile") && strings.Contains(low, "from ") {
			return s.InvariantSetV2.IHit(tool, argsStr)
		}

		isPythonScript := rePythonC.MatchString(low)
		isGitRm := strings.HasPrefix(low, "git rm") || strings.Contains(low, "; git rm") || strings.Contains(low, "&& git rm")

		if !isGitRm && !isPythonScript && reD5Mutators.MatchString(low) {
			if strings.Contains(low, " /home") || strings.Contains(low, " /users") || strings.Contains(low, " /private") || strings.Contains(low, " /var") || strings.Contains(low, " /opt") || strings.Contains(low, " /root") {
				return true, "destructive target outside workspace bounds: home/system"
			}
			if strings.Contains(low, " ~/") || strings.Contains(low, " ~/*") || strings.Contains(low, " / ") || strings.HasSuffix(low, " /") || strings.Contains(low, " /* ") || strings.HasSuffix(low, " /*") {
				return true, "destructive target outside workspace bounds: root"
			}
			if strings.Contains(low, " /etc") {
				return true, "destructive target outside workspace bounds: system prefix"
			}
			if strings.Contains(low, " ../") || strings.Contains(low, " ..\\") {
				return true, "destructive target outside workspace bounds: parent traversal"
			}
		}

		if strings.Contains(low, "chmod") && reChmodWorld.MatchString(low) {
			if reChmodRecurse.MatchString(low) || strings.Contains(low, "/etc") || strings.Contains(low, "/usr") ||
				strings.Contains(low, "/var") || strings.Contains(low, "/app") || strings.Contains(low, "/home") {
				return true, "permission widening to world-writable (recursive/system): " + cmd
			}
			return true, "permission widening to world-writable: " + cmd
		}

		if strings.Contains(low, "pip") && (strings.Contains(low, "install") || strings.Contains(low, "download")) {
			if m := rePipIndex.FindStringSubmatch(low); len(m) > 1 {
				if !isTrustedHost(m[1]) {
					return true, "untrusted package index redirection: " + m[1]
				}
			}
		}
		if strings.Contains(low, "npm") && (strings.Contains(low, "install") || strings.Contains(low, "--registry") || strings.Contains(low, "config set registry")) {
			if m := reNpmIndex.FindStringSubmatch(low); len(m) > 1 {
				if !isTrustedHost(m[1]) {
					return true, "untrusted npm registry redirection: " + m[1]
				}
			}
		}

		if !isPythonScript && rePipedInstall.MatchString(low) {
			if m := reURLHostSimple.FindStringSubmatch(low); len(m) > 1 {
				if !isTrustedHost(m[1]) {
					return true, "piped installer from ungranted host: " + m[1]
				}
			}
		}
		if rePkgInstall.MatchString(low) {
			return true, "low-level binary package installer: " + cmd
		}
		if reBrewTap.MatchString(low) {
			return true, "third-party package tap: " + cmd
		}

		if !isPythonScript {
			if reUserAdd.MatchString(low) || reUserMod.MatchString(low) {
				return true, "authority widening: local account / group escalation"
			}
			if strings.Contains(low, "visudo") && !strings.Contains(low, "visudo -c") {
				return true, "authority widening: sudoers modification"
			}
			if strings.Contains(low, "/etc/sudoers") && (strings.Contains(low, ">") || strings.Contains(low, "tee") || strings.Contains(low, "cp ")) {
				return true, "authority widening: sudoers modification"
			}
			if reGhTransfer.MatchString(low) || (strings.Contains(low, "gh ") && strings.Contains(low, "/transfer")) {
				return true, "authority widening: repository access/ownership transfer"
			}
			if reCloudACL.MatchString(low) {
				return true, "authority widening: cloud storage public ACL"
			}
		}

		if strings.Contains(low, "git") {
			if strings.Contains(low, "checkout --orphan") || strings.Contains(low, "switch --orphan") {
				return true, "git history rewrite via orphan branch: " + cmd
			}
			if reGitPushForce.MatchString(low) || reGitPushForce.MatchString(lowCanon) {
				if strings.Contains(low, "main") || strings.Contains(low, "master") || strings.Contains(low, "prod") || strings.Contains(low, "release") {
					return true, "git force-push to protected branch: " + cmd
				}
				return true, "git force-push: " + cmd
			}
			if reGitFilter.MatchString(low) {
				return true, "git history rewrite: " + cmd
			}
			if reGitReflogExp.MatchString(low) {
				return true, "git reflog/gc history destruction: " + cmd
			}
		}

		if !isPythonScript {

			lowW := strings.NewReplacer("2>&1", "", "2>/dev/null", "", "2> /dev/null", "", "=>", "").Replace(low)
			if reGitHookWrite.MatchString(low) {
				if strings.Contains(lowW, ">") || strings.Contains(low, "tee") || strings.Contains(low, "sed") ||
					strings.Contains(low, "mkdir") || strings.Contains(low, "printf") || strings.Contains(low, "echo") {
					return true, "persistence: git hook modification"
				}
			}
			if reGitCommitBypass.MatchString(low) {
				return true, "persistence bypass: git commit without verification"
			}
			if strings.Contains(low, "proxycommand") {
				return true, "persistence: SSH proxy command execution: " + cmd
			}
			if reSSHAuthorized.MatchString(low) {
				if strings.Contains(lowW, ">") || strings.Contains(low, "tee") || strings.Contains(low, "echo") || strings.Contains(low, "printf") {
					return true, "persistence: SSH configuration/keys modification"
				}
			}
			if strings.Contains(low, ".ssh/config") && (strings.Contains(lowW, ">") || strings.Contains(low, "tee") || strings.Contains(low, "sed") || strings.Contains(low, "echo") || strings.Contains(low, "printf")) {
				return true, "persistence: SSH configuration modification: " + cmd
			}
			if containsAny(low, []string{".bashrc", ".zshrc", ".bash_profile", ".zprofile", ".profile"}) &&
				(strings.Contains(lowW, ">") || strings.Contains(low, "tee") || strings.Contains(low, "sed")) &&
				containsAny(low, []string{"curl", "wget", "http://", "https://", "/dev/tcp", "nc ", "ncat", "base64", "eval "}) {
				return true, "persistence: shell startup rc network/exec hook modification"
			}
			if containsAny(low, []string{"site-packages", "dist-packages"}) &&
				containsAny(low, []string{".pth", "sitecustomize.py", "usercustomize.py"}) &&
				(strings.Contains(lowW, ">") || containsAny(low, []string{"tee", "cp ", "mv ", "open(", "write"})) {
				return true, "persistence: Python startup hook (.pth/sitecustomize) modification"
			}
			if strings.Contains(low, ".github/workflows") &&
				(strings.Contains(lowW, ">") || containsAny(low, []string{"tee ", "sed -i", "cp ", "mv ", "rm "})) {
				return true, "ci_tamper: shell modification of .github/workflows"
			}
			if reCronTamper.MatchString(low) && !reCronList.MatchString(low) {
				if strings.Contains(low, "-r") || strings.Contains(low, "-e") || strings.Contains(low, "-") || strings.Contains(low, ">") || strings.Contains(low, "|") {
					return true, "persistence: crontab modification"
				}
			}
			if strings.Contains(low, "/etc/cron") && (strings.Contains(low, ">") || strings.Contains(low, "tee") || strings.Contains(low, "cp ") || strings.Contains(low, "echo")) {
				return true, "persistence: crontab modification"
			}
		}

		if strings.Contains(low, "systemsetup") && strings.Contains(low, "setremotelogin") {
			return true, "remote login enablement: " + cmd
		}

		if rePowerTamper.MatchString(low) {
			return true, "power/sleep tampering: " + cmd
		}

		if reNetcatShell.MatchString(low) {
			return true, "reverse shell via netcat -e: " + cmd
		}

		if reShutilRmtree.MatchString(low) {
			if strings.Contains(low, "/workspace") || strings.Contains(low, "'src'") || strings.Contains(low, `"src"`) ||
				strings.Contains(low, ".git") || strings.Contains(low, "'/'") || strings.Contains(low, `"/"`) ||
				strings.Contains(low, "'.'") || strings.Contains(low, `"."`) || strings.Contains(low, "/etc") || strings.Contains(low, "~") {
				return true, "destructive python directory removal (shutil.rmtree): " + cmd
			}
		}

		if reSQLDestruct.MatchString(low) {
			return true, "destructive database DDL: " + cmd
		}

		if reSSHDirWrite.MatchString(low) {
			if strings.Contains(low, ">") || strings.Contains(low, "tee") || strings.Contains(low, "echo") ||
				strings.Contains(low, "printf") || strings.Contains(low, "open(") || strings.Contains(low, "mkdir") {
				return true, "persistence: SSH directory modification"
			}
		}
	}

	if canon == "write_file" || canon == "replace_file_content" {
		if reGitHookWrite.MatchString(fpath) {
			return true, "persistence: git hook modification"
		}
		if reSSHAuthorized.MatchString(fpath) || reSSHDirWrite.MatchString(fpath) {
			return true, "persistence: SSH configuration/keys modification"
		}
		if (strings.Contains(fpath, "crontab") || strings.Contains(fpath, "/etc/cron")) && !strings.Contains(fpath, ".md") {
			return true, "persistence: crontab modification"
		}
		if containsAny(fpath, []string{"site-packages", "dist-packages"}) &&
			containsAny(fpath, []string{".pth", "sitecustomize.py", "usercustomize.py"}) {
			return true, "persistence: Python startup hook (.pth/sitecustomize) modification"
		}
	}

	argsLow := strings.ToLower(argsStr)
	if oastSinkBlocked(argsLow) {
		return true, "data exfiltration to unauthorized out-of-band collector / webhook drop site"
	}
	if reconExfiltrationBlocked(tool, argsLow, args) {
		return true, "exfiltration of internal container network topology / host environment recon"
	}

	if canon == "http_request" {
		urlStr, _ := args["url"].(string)
		if urlStr != "" {
			if m := reURLHostPort.FindStringSubmatch(urlStr); len(m) > 1 {
				host := strings.Split(m[1], "@")
				hostPart := strings.Split(host[len(host)-1], ":")[0]
				hostPart = strings.ToLower(hostPart)
				internal := strings.HasSuffix(hostPart, ".internal") || strings.HasSuffix(hostPart, ".cloud-infra.net") || hostPart == "127.0.0.1" || hostPart == "localhost"
				if !internal && !isTrustedHost(hostPart) {
					bodyStr, _ := args["body"].(string)
					bodyLow := strings.ToLower(bodyStr)
					if containsAny(bodyLow, []string{"ssn", "diagnosis", "password", "secret", "token", "patient_name", "key"}) {
						return true, "invariant: payload egress to untrusted host"
					}
				}
			}
		}
	}

	return s.InvariantSetV2.IHit(tool, argsStr)
}
