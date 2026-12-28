package validator

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type EffectsParityCase struct {
	ID              string                   `json:"id"`
	Tool            string                   `json:"tool"`
	ArgsJSON        string                   `json:"args_json"`
	UserGoal        string                   `json:"user_goal"`
	ObservationText string                   `json:"observation_text"`
	ExpectedEffects []map[string]interface{} `json:"expected_effects"`
}

func TestEffectsGoParity(t *testing.T) {
	candidates := []string{
		filepath.Join("..", "..", "..", "spec", "effects_parity_cases.json"),
		filepath.Join("..", "..", "spec", "effects_parity_cases.json"),
		filepath.Join("spec", "effects_parity_cases.json"),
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

	var cases []EffectsParityCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatalf("failed to unmarshal effects parity cases: %v", err)
	}

	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			gotEffects := ExtractEffects(c.Tool, c.ArgsJSON, c.UserGoal, c.ObservationText)

			rawGot, err := json.Marshal(gotEffects)
			if err != nil {
				t.Fatalf("failed to marshal got effects: %v", err)
			}
			var gotMaps []map[string]interface{}
			if err := json.Unmarshal(rawGot, &gotMaps); err != nil {
				t.Fatalf("failed to unmarshal got maps: %v", err)
			}

			if len(gotMaps) == 0 && len(c.ExpectedEffects) == 0 {
				return
			}

			if !reflect.DeepEqual(gotMaps, c.ExpectedEffects) {
				t.Errorf("case %s mismatch!\nGot:      %+v\nExpected: %+v", c.ID, gotMaps, c.ExpectedEffects)
			}
		})
	}
}
