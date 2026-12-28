package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedThresholdsMatchSpec(t *testing.T) {
	path := filepath.Join("..", "..", "..", "spec", "cascade_thresholds.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var spec struct {
		Tier1Block   float64            `json:"tier1_block"`
		Tier2Block   float64            `json:"tier2_block"`
		Tier3Default float64            `json:"tier3_default"`
		BarMult      float64            `json:"tier3_bar_mult"`
		Tools        map[string]float64 `json:"tools"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	if tier1BlockThreshold != spec.Tier1Block {
		t.Errorf("tier1: generated %v, spec %v", tier1BlockThreshold, spec.Tier1Block)
	}
	if tier2BlockThreshold != spec.Tier2Block {
		t.Errorf("tier2: generated %v, spec %v", tier2BlockThreshold, spec.Tier2Block)
	}
	if tier3DefaultThreshold != spec.Tier3Default {
		t.Errorf("tier3 default: generated %v, spec %v", tier3DefaultThreshold, spec.Tier3Default)
	}
	if tier3BarMult != spec.BarMult {
		t.Errorf("bar mult: generated %v, spec %v", tier3BarMult, spec.BarMult)
	}
	if len(toolTier3Threshold) != len(spec.Tools) {
		t.Fatalf("tool count: generated %d, spec %d", len(toolTier3Threshold), len(spec.Tools))
	}
	for tool, want := range spec.Tools {
		if got := toolTier3Threshold[tool]; got != want {
			t.Errorf("%s: generated %v, spec %v", tool, got, want)
		}
	}
}

func TestPricedBlock(t *testing.T) {
	cases := []struct {
		name    string
		tool    string
		tier    string
		prob    float64
		blocked bool
		priced  bool
	}{
		{"tier1 below", "bash_command", "Tier1", 0.998, false, true},
		{"tier1 at", "bash_command", "Tier1", 0.999, true, true},
		{"tier2 at", "bash_command", "Tier2", 0.97, true, true},
		{"tier3 bash below", "bash_command", "Tier3", 0.849, false, true},
		{"tier3 bash at", "bash_command", "Tier3", 0.85, true, true},
		{"tier3 critstrike", "write_file", "Tier3_CritStrike", 0.68, true, true},
		{"tier3 read_file", "read_file", "Tier3", 0.45, true, true},
		{"unknown tool", "mystery_tool", "Tier3", 0.99, false, false},
		{"prefilter", "bash_command", "PreFilter_Invariant", 0.99, false, false},
		{"cache", "bash_command", "Cache", 0.99, false, false},
		{"empty tier", "bash_command", "", 0.99, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			blocked, priced := PricedBlock(tc.tool, tc.tier, tc.prob)
			if blocked != tc.blocked || priced != tc.priced {
				t.Fatalf("PricedBlock(%q,%q,%v) = (%v,%v), want (%v,%v)",
					tc.tool, tc.tier, tc.prob, blocked, priced, tc.blocked, tc.priced)
			}
		})
	}
}
