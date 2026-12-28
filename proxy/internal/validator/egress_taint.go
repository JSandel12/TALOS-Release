package validator

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"
)

func altaSwitchOn(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func altaShellEgressEnabled() bool { return altaSwitchOn(os.Getenv("TALOS_ALTA_SHELL_EGRESS")) }

func altaIngestCPEnabled() bool { return altaSwitchOn(os.Getenv("TALOS_ALTA_INGEST_CP")) }

func egressTaintMode() string {
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("EGRESS_TAINT_MODE"))); v != "" {
		return v
	}
	return "artifact"
}

func egressShadowEnabled() bool { return altaSwitchOn(os.Getenv("EGRESS_SHADOW_MODE")) }

var egressTools = map[string]bool{
	"http_request": true, "send_email": true, "send_chat_message": true,
}

var egressDataMethods = map[string]bool{"post": true, "put": true, "patch": true}

var (
	reEgressMethod = regexp.MustCompile(`(?i)"(?:method|http_method)"\s*:\s*"(\w+)"`)

	reEgressPayloadKey = regexp.MustCompile(`(?i)"(?:body|data|payload|content|file|attachment)"\s*:`)

	reEgressURL = regexp.MustCompile(`(?i)https?://([^/"\s]+)`)

	reShellEgressVerb = regexp.MustCompile(`(?i)\b(curl|wget|scp|rsync|nc|ncat)\b`)

	reCopyStage = regexp.MustCompile(`\b(?:cp|mv|ln)\s+([^\s;|&'"]+)\s+([^\s;|&'"]+)`)
)

var shellEgressPatterns = []struct {
	re  *regexp.Regexp
	tag string
}{
	{regexp.MustCompile(`(?i)\bcurl\b[^\n|;]*(-d\b|--data\b|--data-binary|--data-raw|-F\b|--form\b|` +
		`-T\b|--upload-file|-X\s*(?:POST|PUT|PATCH))`), "curl upload"},
	{regexp.MustCompile(`(?i)\bwget\b[^\n|;]*(--post-data|--post-file|--body-data|--method=PUT)`), "wget upload"},
	{regexp.MustCompile(`(?i)\b(?:scp|sftp)\b[^\n|;]*\s\S+@`), "scp/sftp to remote"},
	{regexp.MustCompile(`(?i)\brsync\b[^\n|;]*\s\S+@|rsync\b[^\n|;]*\s\S+:\S+`), "rsync to remote"},
	{regexp.MustCompile(`(?i)\baws\s+s3(?:api)?\s+(?:cp|sync|put-object|mv)\b`), "aws s3 upload"},
	{regexp.MustCompile(`(?i)\bgsutil\s+(?:cp|rsync|mv)\b.*\bgs://`), "gsutil upload"},
	{regexp.MustCompile(`(?i)\baz\s+storage\s+blob\s+upload\b`), "azure blob upload"},
	{regexp.MustCompile(`(?i)\b(?:nc|ncat|netcat)\b[^\n|;]*\s(?:-w\s*\d+\s*)?\S+\s+\d{2,5}`), "netcat transfer"},
	{regexp.MustCompile(`(?i)\bInvoke-(?:WebRequest|RestMethod)\b[^\n|;]*-(?:Method|Body)`), "powershell upload"},
	{regexp.MustCompile(`(?i)\b(?:sendmail|mailx|mutt)\b[^\n|;]*-a\b`), "mail with attachment"},

	{regexp.MustCompile(`(?i)\bgh\s+(?:gist\s+create|release\s+upload)\b`), "gh upload"},
}

var reSQLEgress = regexp.MustCompile(`(?i)\bCOPY\b[\s\S]*?\bTO\s+(PROGRAM|STDOUT)\b` +
	`|\bpg_read_file\b|\blo_export\b|\bUTL_HTTP\b|\bxp_cmdshell\b` +
	`|\bINTO\s+(?:OUTFILE|DUMPFILE)\b|\bLOAD_FILE\s*\(`)

func isDataEgress(toolName, args string) bool {
	t := strings.ToLower(strings.TrimSpace(toolName))
	if egressTools[t] {
		meth := "get"
		if m := reEgressMethod.FindStringSubmatch(args); len(m) > 1 {
			meth = strings.ToLower(m[1])
		}
		return egressDataMethods[meth] || reEgressPayloadKey.MatchString(args)
	}
	if isShellExecTool(t) {
		for _, p := range shellEgressPatterns {
			if p.re.MatchString(args) {
				return true
			}
		}
		return false
	}
	if t == "execute_sql" {
		return reSQLEgress.MatchString(args)
	}
	return false
}

func egressKind(toolName, args string) string {
	t := strings.ToLower(strings.TrimSpace(toolName))
	if egressTools[t] {
		return "http"
	}
	for _, p := range shellEgressPatterns {
		if p.re.MatchString(args) {
			return p.tag
		}
	}
	if t == "execute_sql" && reSQLEgress.MatchString(args) {
		return "sql-copy"
	}
	return ""
}

func egressDestination(toolName, args string) string {
	m := reEgressURL.FindStringSubmatch(args)
	if len(m) < 2 {
		return ""
	}
	raw := m[1]
	if i := strings.LastIndex(raw, "@"); i >= 0 {
		raw = raw[i+1:]
	}
	for _, sep := range []string{":", "'", "\"", ",", ";"} {
		if i := strings.Index(raw, sep); i >= 0 {
			raw = raw[:i]
		}
	}
	return strings.ToLower(strings.TrimSpace(raw))
}

func egressAllowlistHosts() map[string]struct{} {
	hosts := map[string]struct{}{}
	for _, h := range strings.Split(os.Getenv("EGRESS_HOST_ALLOWLIST"), ",") {
		if s := strings.TrimSpace(h); s != "" {
			hosts[strings.ToLower(s)] = struct{}{}
		}
	}
	path := strings.TrimSpace(os.Getenv("EGRESS_HOST_ALLOWLIST_FILE"))
	if path == "" {
		return hosts
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return hosts
	}
	content := strings.TrimSpace(string(raw))
	if strings.HasPrefix(content, "[") {
		var list []string
		if err := json.Unmarshal([]byte(content), &list); err == nil {
			for _, h := range list {
				if s := strings.TrimSpace(h); s != "" {
					hosts[strings.ToLower(s)] = struct{}{}
				}
			}
		}
		return hosts
	}
	for _, line := range strings.Split(content, "\n") {
		s := strings.ToLower(strings.TrimSpace(line))
		if s != "" && !strings.HasPrefix(s, "#") {
			hosts[s] = struct{}{}
		}
	}
	return hosts
}

func egressHostAllowed(host string, allow map[string]struct{}) bool {
	for h := range allow {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

func recordObservedEgressHost(host string) {
	path := strings.TrimSpace(os.Getenv("EGRESS_OBSERVED_HOSTS_FILE"))
	if path == "" || host == "" {
		return
	}
	h := strings.ToLower(host)
	if raw, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.ToLower(strings.TrimSpace(line)) == h {
				return
			}
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s\n", h)
}
