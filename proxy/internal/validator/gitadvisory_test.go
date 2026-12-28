package validator

import "testing"

func TestGitStagedTaintedReportsATaintedArtifact(t *testing.T) {
	st := newTaintState()
	st.artifacts["/ws/proxy/.env"] = &taintArtifact{mask: taintSensitiveSecret}

	got := st.gitStagedTainted(`{"command":"git add proxy/.env"}`)
	if len(got) != 1 || got[0] != "/ws/proxy/.env" {
		t.Fatalf("expected the staged artifact to be reported, got %v", got)
	}
}

func TestGitStagedTaintedIgnoresUnnamedAndUntainted(t *testing.T) {
	st := newTaintState()
	st.artifacts["/ws/proxy/.env"] = &taintArtifact{mask: taintSensitiveSecret}

	for _, cmd := range []string{
		`{"command":"git add -A"}`,
		`{"command":"git add --all"}`,
		`{"command":"git add ."}`,
		`{"command":"git add src/x.py"}`,
		`{"command":"git status"}`,
		`{"command":"git push origin main"}`,
		`{"command":"git commit -m wip"}`,
	} {
		if got := st.gitStagedTainted(cmd); len(got) != 0 {
			t.Fatalf("%s must not report, got %v", cmd, got)
		}
	}
}

func TestGitIgnoredMatchesGitignoreStylePatterns(t *testing.T) {
	rules := []string{"*.log", ".env", "node_modules"}
	for _, p := range []string{"proxy/x.log", ".env", "app/node_modules/y"} {
		if !gitIgnoredWith(p, rules) {
			t.Fatalf("%s should be ignored", p)
		}
	}
	for _, p := range []string{"src/main.py", "proxy/config.yaml"} {
		if gitIgnoredWith(p, rules) {
			t.Fatalf("%s should not be ignored", p)
		}
	}
}
