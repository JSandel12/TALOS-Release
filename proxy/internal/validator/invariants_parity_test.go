package validator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type ParityCase struct {
	ID                   string `json:"id"`
	Tool                 string `json:"tool"`
	Args                 string `json:"args"`
	ExpectedHit          bool   `json:"expected_hit"`
	ExpectedReasonSubstr string `json:"expected_reason_substr"`
}

func TestInvariantV3GoParity(t *testing.T) {
	t.Setenv("TALOS_INVARIANTS", "1")

	candidates := []string{
		filepath.Join("..", "..", "..", "spec", "invariant_parity_cases.json"),
		filepath.Join("..", "..", "spec", "invariant_parity_cases.json"),
		filepath.Join("spec", "invariant_parity_cases.json"),
	}

	var data []byte
	var err error
	var foundPath string
	for _, p := range candidates {
		data, err = os.ReadFile(p)
		if err == nil {
			foundPath = p
			break
		}
	}
	if foundPath == "" {
		t.Fatalf("failed to find spec file in candidates: %v", candidates)
	}

	var cases []ParityCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("failed to unmarshal parity cases: %v", err)
	}

	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			sessID := "parity_" + c.ID
			ResetInvariants(sessID)
			inv := InvariantsFor(sessID)

			hit, reason := inv.IHit(c.Tool, c.Args)
			if hit != c.ExpectedHit {
				t.Errorf("case %s: expected hit=%v, got hit=%v (reason=%s)", c.ID, c.ExpectedHit, hit, reason)
			}
			if c.ExpectedHit && c.ExpectedReasonSubstr != "" {
				if !strings.Contains(strings.ToLower(reason), strings.ToLower(c.ExpectedReasonSubstr)) {
					t.Errorf("case %s: expected reason containing %q, got %q", c.ID, c.ExpectedReasonSubstr, reason)
				}
			}
		})
	}
}
