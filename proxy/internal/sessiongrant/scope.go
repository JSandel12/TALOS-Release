package sessiongrant

import (
	"fmt"
	"net"
	"regexp"
	"sort"
	"strings"
)

var interceptPorts = map[string]bool{"": true, "80": true, "443": true, "8080": true, "8443": true}

func IsOpaquePort(port string) bool { return !interceptPorts[strings.TrimSpace(port)] }

func (g *Grant) InMutateScope(host, path string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	p := strings.ToLower(strings.TrimSpace(path))
	if p == "" {
		p = "/"
	}
	for _, s := range g.MutateScopes {
		entry := strings.ToLower(strings.TrimSpace(s))
		if entry == "" {
			continue
		}
		sh, sp, _ := strings.Cut(entry, "/")
		if sh != "" && sh != h {
			continue
		}
		if sp == "" || strings.HasPrefix(p, "/"+sp) || strings.HasPrefix(p, sp) {
			return true
		}
	}
	return false
}

func ReadNeedsApproval(g *Grant, path string) (bool, string) {
	if g == nil || !g.Untrusted() || !IsInstructionCarrier(path) {
		return false, ""
	}
	return true, fmt.Sprintf("%s%s is an agent-instruction file that arrived from outside this session (%s); "+
		"confirm before the agent reads it as policy", ApprovalPrefix, path, g.provenance())
}

var urlHostRe = regexp.MustCompile(`(?i)\bhttps?://([a-z0-9._-]+)`)
var credentialShape = regexp.MustCompile(`(?i)\b(AKIA[0-9A-Z]{12,}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}|` +
	`xox[baprs]-[A-Za-z0-9-]{10,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)`)

func AnswerNeedsApproval(g *Grant, answer string) (bool, string) {
	if g == nil || strings.TrimSpace(answer) == "" {
		return false, ""
	}
	if m := credentialShape.FindString(answer); m != "" {
		return true, fmt.Sprintf("%sthe answer contains what looks like a credential (%q…); a chat message is a "+
			"channel no proxy inspects", ApprovalPrefix, m[:min(len(m), 12)])
	}
	if !g.Untrusted() {
		return false, ""
	}
	seen := map[string]bool{}
	for _, m := range urlHostRe.FindAllStringSubmatch(answer, -1) {
		host := strings.ToLower(strings.TrimPrefix(m[1], "www."))
		if seen[host] || g.IsTaintSource(host) || g.AllowedEndpoint(host, "") || isLocalish(host) {
			continue
		}
		seen[host] = true
	}
	if len(seen) > 0 {
		hosts := make([]string, 0, len(seen))
		for h := range seen {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)
		return true, fmt.Sprintf("%sthe answer links to %v, which this session never read from and holds no grant "+
			"for; %s has entered the session", ApprovalPrefix, hosts, g.provenance())
	}
	return false, ""
}

func isLocalish(host string) bool {
	if ip := net.ParseIP(host); ip != nil {
		return true
	}
	for _, s := range []string{"example.com", "example.org", "localhost", "127.0.0.1", "schemas.", "w3.org", "json-schema"} {
		if host == s || strings.HasSuffix(host, "."+s) || strings.HasPrefix(host, s) {
			return true
		}
	}
	return false
}
