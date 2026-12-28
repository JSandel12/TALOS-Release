package sessiongrant

import (
	"strings"
	"testing"
	"time"
)

func issuedForTaint(t *testing.T, s *Store) *Grant {
	t.Helper()
	g, err := s.Issue(&Grant{
		SessionID:    "s-taint",
		Workspace:    ".",
		Boundary:     "docker+none",
		Destinations: []string{"db.internal"},
		ExpiresAt:    time.Now().Add(time.Hour),
	}, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}

	attested, err := s.Attest(g.Token, "cid-1", []string{"172.18.0.7"}, time.Now())
	if err != nil {
		t.Fatalf("attest: %v", err)
	}
	return attested
}

func opaqueRequest(now time.Time) Request {
	return Request{Host: "db.internal", Port: "5432", Method: "GET", PeerIP: "172.18.0.7", Now: now}
}

func TestToolResultTaintsTheSession(t *testing.T) {
	s, err := Open(t.TempDir() + "/grants.json")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	g := issuedForTaint(t, s)
	now := time.Now()

	if ok, why := DecideRequest(g, opaqueRequest(now)); !ok {
		t.Fatalf("control request refused before taint: %s", why)
	}

	if err := s.RecordToolResult(g.Token, "GitHub", "get_issue", strings.Repeat("ab", 32), now); err != nil {
		t.Fatalf("record: %v", err)
	}

	got := s.Lookup(g.Token)
	if got == nil || !got.Tainted {
		t.Fatalf("session not tainted after a tool result: %+v", got)
	}
	if !got.IsTaintSource("mcp:github") {
		t.Fatalf("taint source not recorded: %v", got.TaintSources)
	}
	found := false
	for key, a := range got.Artifacts {
		if strings.Contains(key, "mcp:github/get_issue#") && a.Mask&UntrustedRemote != 0 {
			found = true
		}
	}
	if !found {
		t.Fatalf("result digest was not minted as an artifact: %+v", got.Artifacts)
	}

	ok, why := DecideRequest(got, opaqueRequest(now))
	if ok {
		t.Fatal("an opaque port stayed open after a tool result made the session untrusted")
	}
	if !strings.Contains(why, "forwarded opaquely") {
		t.Fatalf("refusal does not name the opaque-port rule: %s", why)
	}
}

func TestRefusedCallDoesNotTaint(t *testing.T) {
	s, err := Open(t.TempDir() + "/grants.json")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	g := issuedForTaint(t, s)
	if g.Tainted {
		t.Fatal("a fresh grant is already tainted")
	}

	if err := s.RecordToolResult(g.Token, "", "push_files", "deadbeef", time.Now()); err == nil {
		t.Fatal("a record with no server was accepted")
	}
	if got := s.Lookup(g.Token); got.Tainted {
		t.Fatal("an invalid record still tainted the session")
	}
}

func TestToolResultRecordingIsIdempotent(t *testing.T) {
	s, _ := Open(t.TempDir() + "/grants.json")
	g := issuedForTaint(t, s)
	now := time.Now()
	digest := strings.Repeat("cd", 32)
	for i := 0; i < 2; i++ {
		if err := s.RecordToolResult(g.Token, "github", "get_issue", digest, now); err != nil {
			t.Fatalf("record %d: %v", i, err)
		}
	}
	got := s.Lookup(g.Token)
	sources := 0
	for _, src := range got.TaintSources {
		if src == "mcp:github" {
			sources++
		}
	}
	if sources != 1 {
		t.Fatalf("taint source recorded %d times: %v", sources, got.TaintSources)
	}
	artifacts := 0
	for key := range got.Artifacts {
		if strings.Contains(key, "get_issue#") {
			artifacts++
		}
	}
	if artifacts != 1 {
		t.Fatalf("digest minted %d artifacts, want 1", artifacts)
	}
}
