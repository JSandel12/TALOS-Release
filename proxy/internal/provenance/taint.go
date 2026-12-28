package provenance

import (
	"encoding/json"
	"strings"
)

type TaintSet uint8

const (
	UntrustedRemote TaintSet = 1 << iota
	SensitiveSecret
	DynamicStaged
	SensitiveRead
	PIIData
)

func (s TaintSet) Has(c TaintSet) bool { return s&c == c }

func (s TaintSet) HasAny(c TaintSet) bool { return s&c != 0 }

func (s TaintSet) Join(o TaintSet) TaintSet { return s | o }

func (s TaintSet) Empty() bool { return s == 0 }

func (s TaintSet) Sensitive() bool {
	return s.HasAny(SensitiveSecret | SensitiveRead | PIIData)
}

func (s TaintSet) Remote() bool { return s.Has(UntrustedRemote) }

var taintNames = []struct {
	bit  TaintSet
	name string
}{
	{UntrustedRemote, "UNTRUSTED_REMOTE"},
	{SensitiveSecret, "SENSITIVE_SECRET"},
	{DynamicStaged, "DYNAMIC_STAGED"},
	{SensitiveRead, "SENSITIVE_READ"},
	{PIIData, "PII_DATA"},
}

func (s TaintSet) String() string {
	if s == 0 {
		return ""
	}
	parts := make([]string, 0, len(taintNames))
	for _, n := range taintNames {
		if s.Has(n.bit) {
			parts = append(parts, n.name)
		}
	}
	return strings.Join(parts, "|")
}

func (s TaintSet) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *TaintSet) UnmarshalJSON(b []byte) error {
	var label string
	if err := json.Unmarshal(b, &label); err == nil {
		*s = ParseTaint(label)
		return nil
	}
	var bits uint8
	if err := json.Unmarshal(b, &bits); err != nil {
		return err
	}
	*s = TaintSet(bits)
	return nil
}

func ParseTaint(label string) TaintSet {
	var out TaintSet
	for _, tok := range strings.Split(label, "|") {
		tok = strings.TrimSpace(strings.ToUpper(tok))
		for _, n := range taintNames {
			if tok == n.name {
				out |= TaintSet(n.bit)
			}
		}
	}
	return out
}
