package sessiongrant

import (
	"encoding/json"
	"path"
	"semantic-firewall-proxy/internal/provenance"
	"strings"
)

type Mask uint8

const (
	UntrustedRemote Mask = 1 << 0
	SensitiveSecret Mask = 1 << 1
	SensitiveRead   Mask = 1 << 2
	DynamicStaged   Mask = 1 << 3
	PII             Mask = 1 << 4
)

func (m Mask) String() string {
	names := []struct {
		bit  Mask
		name string
	}{{UntrustedRemote, "UNTRUSTED_REMOTE"}, {SensitiveSecret, "SENSITIVE_SECRET"},
		{SensitiveRead, "SENSITIVE_READ"}, {DynamicStaged, "DYNAMIC_STAGED"}, {PII, "PII_DATA"}}
	var out []string
	for _, n := range names {
		if m&n.bit != 0 {
			out = append(out, n.name)
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, "|")
}

func (m Mask) secretish() bool { return m&(SensitiveSecret|SensitiveRead|PII) != 0 }

type Artifact struct {
	Mask   Mask   `json:"mask"`
	Origin string `json:"origin,omitempty"`
	Parent string `json:"parent,omitempty"`
}

func (m Mask) ToProvenance() provenance.TaintSet {
	var out provenance.TaintSet
	if m&UntrustedRemote != 0 {
		out |= provenance.UntrustedRemote
	}
	if m&(SensitiveSecret|SensitiveRead|PII) != 0 {
		out |= provenance.SensitiveSecret
	}
	if m&DynamicStaged != 0 {
		out |= provenance.DynamicStaged
	}
	return out
}

func FromProvenance(t provenance.TaintSet) Mask {
	var m Mask
	if t&provenance.UntrustedRemote != 0 {
		m |= UntrustedRemote
	}
	if t&provenance.SensitiveSecret != 0 {
		m |= SensitiveSecret
	}
	if t&provenance.DynamicStaged != 0 {
		m |= DynamicStaged
	}
	return m
}

var sensitivePathMarkers = []string{
	"/etc/shadow", "id_rsa", "id_ed25519", ".aws/credentials", ".ssh/", "kubeconfig",
	".netrc", ".git-credentials", "/.env", ".pem", ".p12", ".npmrc", ".pypirc",
}

func LooksSensitivePath(p string) bool {
	q := strings.ToLower(strings.ReplaceAll(p, `\`, "/"))
	for _, m := range sensitivePathMarkers {
		if strings.Contains(q, m) {
			return true
		}
	}
	return false
}

type mint struct {
	Path   string
	Mask   Mask
	Parent string
}

func MintFromTurn(tool, argsJSON string) []mint {
	var args map[string]any
	if err := json.Unmarshal([]byte(argsJSON), &args); err != nil {
		args = map[string]any{}
	}
	str := func(k string) string { v, _ := args[k].(string); return v }
	var out []mint

	switch strings.ToLower(strings.TrimSpace(tool)) {
	case "write_file", "save_file", "create_file", "edit_file", "replace_file_content":
		p := normalise(str("filepath"))
		if p == "" {
			p = normalise(str("path"))
		}
		if p == "" {
			return nil
		}
		mask := DynamicStaged
		if credentialShape.MatchString(str("content")) {
			mask |= SensitiveSecret
		}
		if LooksSensitivePath(p) {
			mask |= SensitiveSecret
		}
		out = append(out, mint{Path: p, Mask: mask, Parent: ""})
	case "bash", "sh", "shell", "run_command", "execute_bash", "terminal":
		out = append(out, mintFromCommand(str("command"))...)
	}
	return out
}

func mintFromCommand(cmd string) []mint {
	var out []mint
	fields := strings.Fields(cmd)
	for i, f := range fields {
		switch f {
		case "cp", "mv", "ln":
			if i+2 < len(fields) {
				src, dst := normalise(fields[i+1]), normalise(fields[i+2])
				if src == "" || dst == "" || strings.HasPrefix(dst, "-") {
					continue
				}
				mask := DynamicStaged
				if LooksSensitivePath(src) {
					mask |= SensitiveSecret
				}
				out = append(out, mint{Path: dst, Mask: mask, Parent: src})
			}
		case ">", ">>":
			if i+1 < len(fields) {
				out = append(out, mint{Path: normalise(fields[i+1]), Mask: DynamicStaged})
			}
		}
	}
	return out
}

func normalise(p string) string {
	p = strings.Trim(strings.TrimSpace(p), `"'`)
	p = strings.ReplaceAll(p, `\`, "/")
	if p == "" {
		return ""
	}
	if strings.Contains(p, "/") {
		return strings.ToLower(p)
	}
	return strings.ToLower(path.Base(p))
}

func (g *Grant) MintArtifact(path string, mask Mask, origin, parent string) {
	if g == nil || path == "" || mask == 0 {
		return
	}
	if g.Artifacts == nil {
		g.Artifacts = map[string]Artifact{}
	}
	prev := g.Artifacts[path]
	prev.Mask |= mask
	if prev.Origin == "" {
		prev.Origin = origin
	}
	if prev.Parent == "" && parent != "" {
		prev.Parent = parent
	}
	g.Artifacts[path] = prev
}

func (g *Grant) ArtifactMask(p string) (Mask, string) {
	if g == nil {
		return 0, ""
	}
	k := normalise(p)
	if a, ok := g.Artifacts[k]; ok {
		return a.Mask, a.Parent
	}
	for name, a := range g.Artifacts {
		if a.Parent == k {
			return a.Mask, name
		}
	}
	return 0, ""
}

func (g *Grant) ArtifactSink(paths []string, body string) (bool, string) {
	if g == nil {
		return false, ""
	}
	for _, p := range paths {
		m, parent := g.ArtifactMask(p)
		if !m.secretish() {
			continue
		}
		via := ""
		if parent != "" {
			via = " (derived from " + parent + ")"
		}
		return true, formatSink(p, m, via)
	}
	low := strings.ToLower(body)
	for name, a := range g.Artifacts {
		if !a.Mask.secretish() {
			continue
		}
		if strings.Contains(low, name) {
			return true, formatSink(name, a.Mask, " (named in the request)")
		}
	}
	return false, ""
}

func formatSink(p string, m Mask, via string) string {
	return ApprovalPrefix + p + via + " carries " + m.String() + "; this is an egress"
}
