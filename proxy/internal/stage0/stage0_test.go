package stage0

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestParityFixture(t *testing.T) {
	path := filepath.Join("..", "..", "..", "spec", "stage0_parity_cases.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	var cases []struct {
		ID            string `json:"id"`
		Text          string `json:"text"`
		Path          string `json:"path"`
		ExpectLabel   string `json:"expect_label"`
		ExpectVerdict string `json:"expect_verdict"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatalf("parse fixture: %v", err)
	}
	if len(cases) < 20 {
		t.Fatalf("fixture too small: %d", len(cases))
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			rep := Scan(c.Text, c.Path)
			if rep.Label != c.ExpectLabel || rep.Verdict != c.ExpectVerdict {
				t.Fatalf("got label=%q verdict=%q, want label=%q verdict=%q",
					rep.Label, rep.Verdict, c.ExpectLabel, c.ExpectVerdict)
			}
		})
	}
}

func TestEmbeddedPatternsMatchSource(t *testing.T) {
	src := filepath.Join("..", "..", "..", "ml_engine", "sensitivity", "patterns", "secrets.json")
	raw, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("read source patterns: %v", err)
	}
	var source patternFile
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatalf("parse source: %v", err)
	}
	if len(source.PrefixPatterns) != len(compiledPatterns) {
		t.Fatalf("pattern count: source %d, embedded %d", len(source.PrefixPatterns), len(compiledPatterns))
	}
	for i, p := range source.PrefixPatterns {
		got := compiledPatterns[i]
		if p.ID != got.id || p.Family != got.family || p.Regex != got.rx.String() {
			t.Errorf("pattern %d drifted: source %s/%s, embedded %s/%s", i, p.ID, p.Regex, got.id, got.rx.String())
		}
	}
	if len(source.PlaceholderMarkers) != len(placeholderMarkers) {
		t.Errorf("placeholder markers: source %d, embedded %d", len(source.PlaceholderMarkers), len(placeholderMarkers))
	}
	if len(source.ContextKeywords) != len(contextKeywords) {
		t.Errorf("context keywords: source %d, embedded %d", len(source.ContextKeywords), len(contextKeywords))
	}
}

func TestChecksums(t *testing.T) {
	if !LuhnOK("4111111111111111") || LuhnOK("4111111111111112") {
		t.Fatal("luhn")
	}
	if !CardIINOK("4111111111111111") || CardIINOK("1787344560451235914") {
		t.Fatal("card IIN gate")
	}
	if !IBANOK("GB82WEST12345698765432") || IBANOK("GB82WEST12345698765431") {
		t.Fatal("iban mod-97")
	}
}
