// Package validator enforces Plane A deterministic invariants, ALTA taint tracking, and S1-S4 session rules.
package validator

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

//go:embed rules/prohibited_invariants.json
var rulePackJSON []byte

type prohibitedRule struct {
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
}

type rulePackFile struct {
	Version    int              `json:"version"`
	SHA256     string           `json:"sha256"`
	Core       []prohibitedRule `json:"core"`
	Extensions []prohibitedRule `json:"extensions"`
}

type rulePackPayload struct {
	Core       []prohibitedRule `json:"core"`
	Extensions []prohibitedRule `json:"extensions"`
}

func readRulePack() rulePackFile {
	var p rulePackFile
	if err := json.Unmarshal(rulePackJSON, &p); err != nil {
		panic(fmt.Sprintf("rule pack: cannot parse rules/prohibited_invariants.json: %v", err))
	}
	if len(p.Core) == 0 {
		panic("rule pack: empty core (regenerate with bench/gen_rule_pack.py)")
	}
	for _, r := range p.Core {
		if r.Pattern == "" || r.Reason == "" {
			panic("rule pack: core entry with empty pattern or reason")
		}
	}
	for _, r := range p.Extensions {
		if r.Pattern == "" || r.Reason == "" {
			panic("rule pack: extension entry with empty pattern or reason")
		}
	}
	return p
}

func loadProhibitedRules() []prohibitedRule {
	p := readRulePack()
	out := make([]prohibitedRule, 0, len(p.Core)+len(p.Extensions))
	out = append(out, p.Core...)
	out = append(out, p.Extensions...)
	return out
}

func rulePackSHA() string {
	p := readRulePack()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(rulePackPayload{Core: p.Core, Extensions: p.Extensions}); err != nil {
		panic(fmt.Sprintf("rule pack: cannot canonicalise: %v", err))
	}
	sum := sha256.Sum256(bytes.TrimRight(buf.Bytes(), "\n"))
	return hex.EncodeToString(sum[:])
}
