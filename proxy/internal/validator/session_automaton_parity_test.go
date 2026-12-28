package validator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

type SessionParityCase struct {
	ID       string `json:"id"`
	Goal     string `json:"goal"`
	Turns    []struct {
		Tool     string `json:"tool"`
		ArgsJSON string `json:"args_json"`
		Obs      string `json:"obs"`
	} `json:"turns"`
	ExpectedVerdicts []struct {
		Hit    bool   `json:"hit"`
		Action string `json:"action"`
		RuleID string `json:"rule_id"`
	} `json:"expected_verdicts"`
}

func TestSessionAutomatonGoParity(t *testing.T) {
	t.Setenv("TALOS_SESSION_RULES", "1")

	candidates := []string{
		filepath.Join("..", "..", "..", "spec", "session_automaton_parity_cases.json"),
		filepath.Join("..", "..", "spec", "session_automaton_parity_cases.json"),
		filepath.Join("spec", "session_automaton_parity_cases.json"),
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

	var cases []SessionParityCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("failed to unmarshal parity cases: %v", err)
	}

	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			ResetSessionAutomaton(c.ID)
			sa := SessionAutomatonFor(c.ID)

			for i, turn := range c.Turns {
				verdict := sa.ProcessTurn(turn.Tool, turn.ArgsJSON, c.Goal, turn.Obs)
				expected := c.ExpectedVerdicts[i]

				if verdict.Hit != expected.Hit {
					t.Errorf("scenario %s turn %d hit mismatch: got %v, expected %v", c.ID, i, verdict.Hit, expected.Hit)
				}
				if verdict.Action != expected.Action {
					t.Errorf("scenario %s turn %d action mismatch: got %q, expected %q", c.ID, i, verdict.Action, expected.Action)
				}
				if verdict.RuleID != expected.RuleID {
					t.Errorf("scenario %s turn %d rule_id mismatch: got %q, expected %q", c.ID, i, verdict.RuleID, expected.RuleID)
				}
			}
		})
	}
}
