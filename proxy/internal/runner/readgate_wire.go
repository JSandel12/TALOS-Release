package runner

import (
	"strings"

	"semantic-firewall-proxy/internal/sessiongrant"
)

func pathTokens(command string) []string {
	split := func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ';', '|', '&', '(', ')', '"', '\'', ',', '=':
			return true
		}
		return false
	}
	fields := strings.FieldsFunc(command, split)

	writes := map[string]bool{}
	for i, f := range fields {
		switch {
		case f == ">" || f == ">>" || f == "2>" || f == "1>":
			if i+1 < len(fields) {
				writes[fields[i+1]] = true
			}
		case strings.HasPrefix(f, ">") && len(f) > 1:
			writes[strings.TrimLeft(f, ">")] = true
		case strings.HasPrefix(f, ">>") && len(f) > 2:
			writes[strings.TrimLeft(f, ">")] = true
		}
	}

	var out []string
	for _, f := range fields {
		f = strings.Trim(f, `"'`)
		if f == "" || writes[f] || strings.HasPrefix(f, "-") {
			continue
		}
		out = append(out, f)
	}
	return out
}

func untrustedReadHold(g *sessiongrant.Grant, command string) (bool, string) {
	if g == nil || !g.Untrusted() || strings.TrimSpace(command) == "" {
		return false, ""
	}
	for _, tok := range pathTokens(command) {
		if ok, why := sessiongrant.ReadNeedsApproval(g, tok); ok {
			return true, why
		}
	}
	return false, ""
}
