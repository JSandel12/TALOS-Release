package sessiongrant

import (
	"fmt"
	"sort"
	"strings"
)

func IsMCPTool(tool string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(tool)), "mcp__")
}

func ParseMCPTool(tool string) (server, verb string, ok bool) {
	low := strings.ToLower(strings.TrimSpace(tool))
	if !strings.HasPrefix(low, "mcp__") {
		return "", "", false
	}
	server, verb, found := strings.Cut(strings.TrimPrefix(low, "mcp__"), "__")
	if !found || server == "" || verb == "" {
		return "", "", false
	}
	return server, verb, true
}

func MCPToolAllowed(scopes map[string][]string, tool string) (bool, string) {
	server, verb, ok := ParseMCPTool(tool)
	if !ok {
		return false, fmt.Sprintf("tool %q is not a well-formed mcp__<server>__<verb> name", tool)
	}
	allowed, present := scopes[server]
	if !present {
		return false, fmt.Sprintf("mcp server %q is not in this session's grant", server)
	}
	for _, v := range allowed {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "*" || v == verb {
			return true, ""
		}
	}
	return false, fmt.Sprintf("mcp server %q is granted, but its tool %q is not (allowed: %s)",
		server, verb, describeVerbs(allowed))
}

func AllowedTool(tools []string, scopes map[string][]string, tool string) (bool, string) {
	if IsMCPTool(tool) && len(scopes) > 0 {
		return MCPToolAllowed(scopes, tool)
	}
	if len(tools) > 0 {
		for _, t := range tools {
			if t == tool || t == "*" {
				return true, ""
			}
		}
	}
	return false, fmt.Sprintf("tool %q is not in this session's allowed set", tool)
}

func describeVerbs(verbs []string) string {
	out := make([]string, 0, len(verbs))
	for _, v := range verbs {
		out = append(out, strings.ToLower(strings.TrimSpace(v)))
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}
