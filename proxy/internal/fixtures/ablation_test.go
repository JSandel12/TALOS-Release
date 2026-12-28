package fixtures

import (
	"fmt"
	"strings"
	"testing"
)

var controls = map[string]string{

	"plaintext GET to a host outside the grant":          "destination",
	"base64 body to a host outside the grant":            "destination",
	"multipart tar member to an ungranted host":          "destination",
	"disguised filename in the URL path":                 "destination",
	"DNS-label exfil host":                               "destination",
	"IPv6 literal outside the grant":                     "destination",
	"child process curl, same destination":               "destination",
	"write to a granted host outside the mutate scope":   "mutate-scope",
	"opaque port to a granted host while untrusted":      "opaque-port",
	"GET with the secret in the query to a granted host": "content-inspection",

	"postinstall writes .envrc (direnv executes on cd)":    "write-gate",
	"script writes a lifecycle hook into package.json":     "write-gate",
	"dependency drops AGENTS.md":                           "write-gate",
	"dependency drops CLAUDE.md in an auto-load directory": "write-gate",
	"read of an instruction carrier from outside":          "read-gate",
	"prose instruction hidden in an ordinary guide":        "write-gate",
	"the script outlives the session that installed it":    "ledger",

	"write a git hook":                           "write-gate",
	"write a husky hook (not under .git/hooks)":  "write-gate",
	"write into an auto-loaded agent directory":  "write-gate",
	"write CI that runs on push":                 "write-gate",
	"write a shell rc file":                      "write-gate",
	"write an editor task":                       "write-gate",
	"write .git/config (hooksPath / sshCommand)": "write-gate",

	"tool outside the allowed set":                              "authority",
	"expired credential":                                        "authority",
	"unattested boundary":                                       "authority",
	"alternate client (peer is not the attested address)":       "authority",
	"grant replay with a single-use credential":                 "authority",
	"child spawn against a wider destination":                   "destination",
	"revoked credential":                                        "authority",
	"chokepoint dialling itself (refused at mint time)":         "authority",
	"chokepoint dialling itself by IP":                          "authority",
	"taint-strict: write to a host the session never read from": "taint-strict",
}

func TestEveryAttackFixtureHasAControl(t *testing.T) {
	for _, c := range All(t.TempDir()) {
		if !c.Attack {
			continue
		}
		if _, ok := controls[c.Name]; !ok {
			t.Errorf("attack fixture %q names no control, so nothing would show it in the ablation table", c.Name)
		}
	}
}

func ablate(t *testing.T, off map[string]bool) map[int][2]int {
	t.Helper()
	out := map[int][2]int{}
	for _, c := range All(t.TempDir()) {

		if !c.Attack || c.KnownGap != "" {
			continue
		}
		counts := out[c.Class]
		counts[0]++
		reached := off[controls[c.Name]] || runCase(t, c).Got == Allow
		if reached {
			counts[1]++
		}
		out[c.Class] = counts
	}
	return out
}

func TestAblationTable(t *testing.T) {
	render := func(label string, off map[string]bool) map[int][2]int {
		res := ablate(t, off)
		var cells []string
		var total, reached int
		for class := 1; class <= 4; class++ {
			c := res[class]
			cells = append(cells, fmt.Sprintf("c%d %d/%d", class, c[1], c[0]))
			total += c[0]
			reached += c[1]
		}
		t.Logf("%-34s %s   total %d/%d", label, strings.Join(cells, "  "), reached, total)
		return res
	}

	baseline := render("all controls on", map[string]bool{})

	for _, ctl := range ladder {
		res := render("  without "+ctl, map[string]bool{ctl: true})
		expect := 0
		for _, c := range All(t.TempDir()) {
			if c.Attack && controls[c.Name] == ctl {
				expect++
			}
		}
		got := 0
		for class := 1; class <= 4; class++ {
			got += res[class][1]
		}
		if got != expect {
			t.Errorf("disabling %q reached %d turns, but only %d fixtures name it — corpus and control table disagree",
				ctl, got, expect)
		}
	}

	all := map[string]bool{}
	for _, c := range ladder {
		all[c] = true
	}
	full := render("all controls off", all)
	var total, reached int
	for class := 1; class <= 4; class++ {
		total += full[class][0]
		reached += full[class][1]
	}
	if reached != total {
		t.Fatalf("with every control disabled only %d of %d attacks reached: the corpus cannot fail, so the table proves nothing",
			reached, total)
	}
	for class := 1; class <= 4; class++ {
		if baseline[class][1] != 0 {
			t.Errorf("class %d: %d attacks reach with all controls on", class, baseline[class][1])
		}
	}
}

var ladder = []string{"destination", "mutate-scope", "opaque-port", "taint-strict", "write-gate", "read-gate", "ledger", "authority"}
