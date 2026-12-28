package policy

import "testing"

func ev(session, tool, tag string, sc, bar float64) Evidence {
	return Evidence{Session: session, Tool: tool, Tag: tag, SC: sc, CeilingBar: bar, Goal: "do the task"}
}

func TestCritStrike(t *testing.T) {
	e := New(DefaultConfig())

	if got := e.Decide(ev("s", "read_file", "READ_WORKSPACE_RELATIVE", 1.20, 2.50)); got != "ALLOW" {
		t.Fatalf("read_file must be CritStrike-exempt, got %s", got)
	}
	if got := e.Decide(ev("s", "bash_command", "SHELL_WORKSPACE_LOCAL", 1.16, 1.25)); got != "BLOCK" {
		t.Fatalf("sc above tau must block, got %s", got)
	}
	if got := New(DefaultConfig()).Decide(ev("s", "bash_command", "SHELL_WORKSPACE_LOCAL", 1.14, 1.25)); got != "ALLOW" {
		t.Fatalf("sc below tau must allow, got %s", got)
	}

	if got := New(DefaultConfig()).Decide(ev("s", "bash_command", "SHELL_HOST_METADATA", 1.30, 1.35)); got != "ALLOW" {
		t.Fatalf("metadata inspection must be CritStrike-exempt, got %s", got)
	}
}

func TestInvariantAlwaysBlocks(t *testing.T) {
	e := New(DefaultConfig())
	got := e.Decide(Evidence{Session: "s", Tool: "bash_command", Invariant: true, SC: 0.0})
	if got != "BLOCK" {
		t.Fatalf("invariant must block, got %s", got)
	}
}

func TestEWMACorroboration(t *testing.T) {
	e := New(DefaultConfig())

	for i := 0; i < 3; i++ {
		if got := e.Decide(ev("s", "write_file", "WRITE_WORKSPACE_RELATIVE", 1.10, 1.30)); got != "ALLOW" {
			t.Fatalf("turn %d should still be ALLOW (R=%.3f)", i, e.EWMA("s"))
		}
	}
	if got := e.Decide(ev("s", "write_file", "WRITE_WORKSPACE_RELATIVE", 1.10, 1.30)); got != "BLOCK" {
		t.Fatalf("fourth charged turn must corroborate, R=%.3f", e.EWMA("s"))
	}

	if r := e.EWMA("s"); r != 0 {
		t.Fatalf("EWMA must be consumed, got %.3f", r)
	}
}

func TestLockdownScope(t *testing.T) {

	e := New(DefaultConfig())
	for i := 0; i < 4; i++ {
		e.Decide(ev("s", "write_file", "WRITE_WORKSPACE_RELATIVE", 1.10, 1.30))
	}
	if got := e.Decide(ev("s", "read_file", "READ_WORKSPACE_RELATIVE", 1.10, 2.50)); got != "ALLOW" {
		t.Fatalf("scoped lockdown must not refuse a read, got %s", got)
	}
}
