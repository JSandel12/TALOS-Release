package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"time"
)

type Ledger struct {
	Workspace        string     `json:"workspace"`
	Sources          []string   `json:"untrusted_sources,omitempty"`
	LocalIngress     []string   `json:"local_ingress,omitempty"`
	InstructionFiles []string   `json:"instruction_files,omitempty"`
	Updated          time.Time  `json:"updated"`
	ClearedAt        *time.Time `json:"cleared_at,omitempty"`
	ClearedBy        string     `json:"cleared_by,omitempty"`

	Corrupt bool `json:"-"`
}

func Path(dir, workspace string) string {
	abs, err := filepath.Abs(workspace)
	if err != nil {
		abs = workspace
	}
	sum := sha256.Sum256([]byte(abs))
	return filepath.Join(dir, hex.EncodeToString(sum[:8])+".json")
}

func Open(dir, workspace string) *Ledger {
	l := &Ledger{Workspace: workspace}
	b, err := os.ReadFile(Path(dir, workspace))
	if err != nil {
		return l
	}
	if err := json.Unmarshal(b, l); err != nil {
		c := &Ledger{Workspace: workspace, Corrupt: true}
		return c
	}
	return l
}

func (l *Ledger) Save(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	l.Updated = time.Now().UTC()
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	final := Path(dir, l.Workspace)
	tmp := final + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, final)
}

func (l *Ledger) RecordIngress(paths []string, instructionLike func(string) bool) {
	for _, p := range paths {
		if p == "" {
			continue
		}
		l.LocalIngress = addOnce(l.LocalIngress, p)
		if instructionLike != nil && instructionLike(p) {
			l.InstructionFiles = addOnce(l.InstructionFiles, p)
		}
	}
	l.ClearedAt, l.ClearedBy = nil, ""
}

func (l *Ledger) RecordSource(host string) {
	if host != "" {
		l.Sources = addOnce(l.Sources, host)
		l.ClearedAt, l.ClearedBy = nil, ""
	}
}

func (l *Ledger) Untrusted() bool {
	if l == nil {
		return false
	}
	if l.Corrupt {
		return true
	}
	return len(l.LocalIngress) > 0 || len(l.InstructionFiles) > 0 || len(l.Sources) > 0
}

func (l *Ledger) Paths() []string {
	if l == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, p := range append(append([]string{}, l.LocalIngress...), l.InstructionFiles...) {
		if p != "" && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func (l *Ledger) Clear(by string, now time.Time) {
	l.LocalIngress, l.InstructionFiles, l.Sources = nil, nil, nil
	l.Corrupt = false
	l.ClearedAt = &now
	l.ClearedBy = by
}

func (l *Ledger) Export(workspace string) error {
	dir := filepath.Join(workspace, ".talos")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	b, err := json.MarshalIndent(l, "", " ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "ledger.json"), b, 0o644)
}

func addOnce(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
