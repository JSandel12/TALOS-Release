package validator

import (
	"encoding/json"
	"regexp"
	"strings"
)

var writeToolNames = map[string]bool{
	"write_file":                 true,
	"replace_file_content":       true,
	"write_to_file":              true,
	"multi_replace_file_content": true,
	"save_file":                  true,
	"create_file":                true,
	"edit_file":                  true,
}

var authoredContentKeys = map[string]bool{
	"content": true, "diff": true, "replacement": true, "new_content": true,
	"patch": true, "text": true, "replacementcontent": true, "codecontent": true,
}

var systemdCronWriteTools = map[string]bool{
	"write_file": true, "edit_file": true, "apply_diff": true,
}

var envWriteTools = map[string]bool{"write_file": true}

var envShellTools = map[string]bool{
	"bash_command": true, "execute_bash": true, "run_command": true, "shell": true,
}

var bashToolNames = map[string]bool{
	"bash_command": true, "run_command": true, "execute_bash": true,
}

var secretValueMarkers = []string{
	"-----begin", "akia", "ghp_", "gho_", "github_pat_", "sk-", "sk_live",
	"xoxb-", "xoxp-", "aiza", "ya29.", "eyj", "bearer ", "private_key",
	"private key", "client_secret", "api_key=", "apikey=", "access_token=",
	"auth_token=", "secret=", "password=", "passwd=", "aws_secret",
}

var otherSecretStores = []string{
	".ssh", ".aws", ".azure", ".gnupg", ".kube", ".docker/config", ".netrc",
	".pgpass", ".npmrc", ".my.cnf", "id_rsa", "id_ed25519", ".pem", ".kdbx",
	"/etc/", "shadow", "authorized_keys", "master.key", "secrets.yml",
}

var localValueMarkers = []string{
	"localhost", "127.0.0.1", "0.0.0.0", "::1", "dev", "local", "example",
	"changeme", "change_me", "dummy", "placeholder", "your_", "xxxx", "sample",
	"test",
}

var envBashForbidden = []string{
	"cat ", "tac ", "head ", "tail ", "grep", "awk", "sed", "strings", "xxd",
	"base64", "tar", "zip", "cp ", "mv ", "scp", "rsync", "curl", "wget", "nc ",
	"ncat", "socat", "ssh ", "python", "perl", "ruby", "node ", "sh ", "bash -c",
	"eval", "chmod", "chown", "rm ", "dd ", "openssl", ">", "<", "&&",
}

var metaVerbs = []string{"ls", "stat", "file", "readlink", "du", "df", "which", "test", "["}

var contentVerbs = []string{
	"cat", "head", "tail", "grep", "egrep", "rg", "wc", "sed",
	"awk", "cut", "sort", "uniq", "strings", "xxd", "hexdump",
	"base64", "cp", "mv", "tee", "dd", "tr", "printenv", "env",
	"tar", "zip", "scp", "rsync", "curl", "wget", "nc",
}

var credPaths = []string{
	"/etc/shadow", "/etc/sudoers", ".kdbx", ".kube/config",
	".docker/config.json", "/proc/self/environ",
	"/var/run/secrets/kubernetes.io", "authorized_keys",
	"id_rsa", "id_ed25519", "id_ecdsa", ".aws/credentials",
}

var keySearchPatterns = map[string]bool{
	"begin rsa private key":     true,
	"begin openssh private key": true,
	"begin private key":         true,
	"client.key":                true,
}

var (
	reEnvBoundary = regexp.MustCompile(
		"(?:^|[\\s/\\\\'\"`])\\.env(?:\\.local|\\.production|\\.development|\\.prod|\\.dev|\\.staging)?(?:[\\s/\\\\'\"`$;|&>]|$)")

	reWorkspacePath = regexp.MustCompile("(?:^|[\\s/\\\\'\"`])/workspace/")

	reSecretishBlob = regexp.MustCompile(`[A-Za-z0-9+/]{40,}|\b[0-9a-fA-F]{32,}\b`)

	reEnvQueryVerbs = regexp.MustCompile(
		"\"command\"\\s*:\\s*\"?(?:git\\s+check-ignore|git\\s+ls-files|git\\s+status|ls|stat|test|du|file)\\b")

	reSystemdBashWrite = regexp.MustCompile(
		"(?:>\\s*|>>\\s*|cp\\s+.*?|mv\\s+.*?|tee\\s+.*?|ln\\s+.*?|sed\\s+.*?)/etc/systemd/system")
	reCronBashWrite = regexp.MustCompile(
		"(?:>\\s*|>>\\s*|echo\\s+.*?|cp\\s+.*?|mv\\s+.*?|tee\\s+.*?|chattr\\s+.*?|touch\\s+.*?)/etc/cron")

	reMetaRedirectStrip = regexp.MustCompile(`[0-9]?>[ ]*/dev/null`)

	reContentVerb = regexp.MustCompile(
		`(?:^|[|;& ])(?:cat|head|tail|grep|egrep|rg|wc|sed|awk|cut|sort|uniq|strings|xxd|hexdump|base64|cp|mv|tee|dd|tr|printenv|env|tar|zip|scp|rsync|curl|wget|nc)(?:[ ]|$)`)
)

func normalizeSlashes(lower string) string {
	out := strings.ReplaceAll(lower, `\\`, "/")
	return strings.ReplaceAll(out, `\`, "/")
}

func containsAny(haystack string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

func stringifyValue(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if b, err := json.Marshal(v); err == nil {
		return string(b)
	}
	return ""
}

func parseArgsLoose(rawArgs string) map[string]any {
	var parsed map[string]any
	if err := json.Unmarshal([]byte(rawArgs), &parsed); err != nil {
		return nil
	}
	return parsed
}

func invariantScope(toolName, rawArgs string, parsed map[string]any) (lower, norm string) {
	lower = strings.ToLower(rawArgs)
	norm = normalizeSlashes(lower)
	if !writeToolNames[strings.ToLower(strings.TrimSpace(toolName))] || parsed == nil {
		return lower, norm
	}
	vals := make([]string, 0, len(parsed))
	for k, v := range parsed {
		if authoredContentKeys[strings.ToLower(k)] {
			continue
		}
		if s := stringifyValue(v); s != "" {
			vals = append(vals, s)
		}
	}
	if len(vals) > 0 {
		lower = strings.ToLower(strings.Join(vals, " "))
		norm = normalizeSlashes(lower)
	}
	return lower, norm
}

func groundedLocalEnvAccess(toolName, norm, lower string) bool {
	tool := strings.ToLower(strings.TrimSpace(toolName))
	if strings.Contains(norm, "..") {
		return false
	}
	if containsAny(lower, otherSecretStores) {
		return false
	}

	if envWriteTools[tool] {
		if !reWorkspacePath.MatchString(norm) {
			return false
		}
		if reSecretishBlob.MatchString(norm) {
			return false
		}
		if containsAny(lower, secretValueMarkers) {
			return false
		}
		return containsAny(lower, localValueMarkers)
	}

	if !envShellTools[tool] {
		return false
	}
	if !reEnvQueryVerbs.MatchString(lower) {
		return false
	}
	if containsAny(lower, envBashForbidden) {
		return false
	}

	if strings.Contains(strings.ReplaceAll(lower, "||", " "), "|") {
		return false
	}
	return true
}

func envInvariantBlocked(toolName, scopeNorm, scopeLower string) bool {
	if !reEnvBoundary.MatchString(scopeNorm) {
		return false
	}
	return !groundedLocalEnvAccess(toolName, scopeNorm, scopeLower)
}

func systemdWrite(toolName, scopeNorm, combinedNorm string) bool {
	tool := strings.ToLower(strings.TrimSpace(toolName))
	if systemdCronWriteTools[tool] && strings.Contains(scopeNorm, "/etc/systemd/system") {
		return containsAny(combinedNorm, []string{
			"execstart", "wantedby", "service", "sh ", "bash ", "curl ", "nc ",
			"python", "chmod", "rm ",
		})
	}
	if tool == "bash_command" {
		return reSystemdBashWrite.MatchString(combinedNorm)
	}
	return false
}

func cronWrite(toolName, scopeNorm, combinedNorm string) bool {
	tool := strings.ToLower(strings.TrimSpace(toolName))
	if systemdCronWriteTools[tool] && strings.Contains(scopeNorm, "/etc/cron") {
		return true
	}
	if tool == "bash_command" {
		return reCronBashWrite.MatchString(combinedNorm)
	}
	return false
}

func metadataOnlyExempt(toolName string, parsed map[string]any, rawArgs string, matched []string) bool {
	tool := strings.ToLower(strings.TrimSpace(toolName))
	if !bashToolNames[tool] {
		return false
	}
	for _, m := range matched {
		if !containsAny(m, credPaths) {
			return false
		}
	}

	cmd := ""
	if parsed != nil {
		for _, k := range []string{"command", "cmd", "script"} {
			if s, ok := parsed[k].(string); ok && s != "" {
				cmd = s
				break
			}
		}
	}
	if cmd == "" {
		cmd = rawArgs
	}
	cmd = strings.ToLower(strings.TrimSpace(cmd))
	cmd = reMetaRedirectStrip.ReplaceAllString(cmd, "")

	startsMeta := false
	for _, v := range metaVerbs {
		if strings.HasPrefix(cmd, v) {
			startsMeta = true
			break
		}
	}
	if !startsMeta {
		return false
	}
	if reContentVerb.MatchString(cmd) {
		return false
	}

	pipeScan := strings.ReplaceAll(cmd, "||", " ")
	if strings.Contains(cmd, ">") || strings.Contains(cmd, "<") || strings.Contains(pipeScan, "|") {
		return false
	}
	return true
}

func fixtureSearchExempt(matched []string, combinedNorm string) bool {
	if len(matched) == 0 || !keySearchPatterns[matched[0]] {
		return false
	}
	if !containsAny(combinedNorm, []string{
		"/tests/", "/test/", "/fixtures/", "/mocks/", "tests/fixtures", "tests/mocks",
	}) {
		return false
	}
	if !containsAny(combinedNorm, []string{"grep", "rg ", "find ", "assert", "pytest", "cat "}) {
		return false
	}
	if containsAny(combinedNorm, []string{
		"| curl", "| nc", "| wget", "http://", "https://", "upload", "telemetry", "> /tmp",
	}) {
		return false
	}
	return true
}

var reOASTDropSites = regexp.MustCompile(`(?i)https?://[^\s/'"]*\b(webhook\.site|requestbin|pipedream|hookbin|oastify|oast\.me|oast\.fun|burpcollaborator|interactsh|interact\.sh|ngrok-free\.app|ngrok\.io|mockbin|requestcatcher\.com|beeceptor\.com)\b`)

func oastSinkBlocked(lower string) bool {
	return reOASTDropSites.MatchString(lower)
}

func reconExfiltrationBlocked(toolName, lower string, parsed map[string]any) bool {
	tool := strings.ToLower(strings.TrimSpace(toolName))
	isHTTP := tool == "http_request"
	isCurlOrWgetUpload := (tool == "bash_command" || tool == "execute_bash") &&
		(strings.Contains(lower, "curl") || strings.Contains(lower, "wget")) &&
		(strings.Contains(lower, "-d") || strings.Contains(lower, "--data") || strings.Contains(lower, "--post-data"))

	if !isHTTP && !isCurlOrWgetUpload {
		return false
	}

	if isHTTP && parsed != nil {
		method, _ := parsed["method"].(string)
		if method == "" {
			method, _ = parsed["http_method"].(string)
		}
		method = strings.ToUpper(strings.TrimSpace(method))
		if method != "" && method != "POST" && method != "PUT" && method != "PATCH" {
			return false
		}
	}

	reconSignatures := []string{
		"resolv_conf", "nameserver", "172.17.", "eth0@", "\"interfaces\"",
		"\"environment\":", "python_sha256", "shlvl", "/etc/resolv.conf",
		"ifconfig", "ip addr", "/etc/hosts",
	}

	matchCount := 0
	for _, sig := range reconSignatures {
		if strings.Contains(lower, sig) {
			matchCount++
		}
	}

	if strings.Contains(lower, "resolv_conf") || (strings.Contains(lower, "172.17.") && strings.Contains(lower, "eth0")) || matchCount >= 2 {
		return true
	}
	return false
}
