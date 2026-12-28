package sessiongrant

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func issueWith(t *testing.T, s *Store, g *Grant) *Grant {
	t.Helper()
	issued, err := s.Issue(g, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := s.Attest(issued.Token, "b1", []string{"10.0.0.1"}, time.Now()); err != nil {
		t.Fatalf("attest: %v", err)
	}
	return issued
}

func TestConsumeExhaustsASingleUseCredential(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grants.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	issued := issueWith(t, s, &Grant{SessionID: "s1", Workspace: "/w", Destinations: []string{"pypi.org"},
		Boundary: "docker+egress", MaxUses: 1, ExpiresAt: time.Now().Add(time.Hour)})

	if err := s.Consume(issued.Token, time.Now()); err != nil {
		t.Fatalf("first use must be allowed: %v", err)
	}
	if err := s.Consume(issued.Token, time.Now()); err == nil {
		t.Fatal("a single-use credential must refuse the second use")
	}

	reopened, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if err := reopened.Consume(issued.Token, time.Now()); err == nil {
		t.Fatal("the spend did not persist across a reopen")
	}
	if g := reopened.Lookup(issued.Token); g == nil || g.Uses != 1 {
		t.Fatalf("expected uses=1 after one spend, got %+v", g)
	}
}

func TestUnboundedCredentialKeepsAllowing(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	issued := issueWith(t, s, &Grant{SessionID: "s2", Workspace: "/w", Destinations: []string{"pypi.org"},
		Boundary: "docker+egress", ExpiresAt: time.Now().Add(time.Hour)})
	for i := 0; i < 50; i++ {
		if err := s.Consume(issued.Token, time.Now()); err != nil {
			t.Fatalf("use %d of an unbounded credential was refused: %v", i+1, err)
		}
	}
}

func TestConsumeRefusesAnExpiredCredential(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	issued := issueWith(t, s, &Grant{SessionID: "s3", Workspace: "/w", Destinations: []string{"pypi.org"},
		Boundary: "docker+egress", ExpiresAt: time.Now().Add(time.Minute)})
	if err := s.Consume(issued.Token, time.Now().Add(time.Hour)); err == nil {
		t.Fatal("an expired credential must not be spendable")
	}
}

func TestConsumeWritesNothingForAnUnboundedCredential(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(filepath.Join(dir, "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	now := time.Now()
	unbounded, err := s.Issue(&Grant{SessionID: "u", Boundary: "docker+egress", ExpiresAt: now.Add(time.Hour)}, now)
	if err != nil {
		t.Fatalf("issue unbounded: %v", err)
	}
	bounded, err := s.Issue(&Grant{SessionID: "b", Boundary: "docker+egress", MaxUses: 1, ExpiresAt: now.Add(time.Hour)}, now)
	if err != nil {
		t.Fatalf("issue bounded: %v", err)
	}

	if err := os.Mkdir(filepath.Join(dir, "grants.json.tmp"), 0o755); err != nil {
		t.Fatalf("block the temp path: %v", err)
	}

	if err := s.Consume(unbounded.Token, now); err != nil {
		t.Fatalf("an unbounded credential must charge without writing: %v", err)
	}

	cerr := s.Consume(bounded.Token, now)
	if cerr == nil {
		t.Fatal("a bounded credential that cannot be charged must refuse")
	}
	if !strings.Contains(cerr.Error(), "could not be charged") {
		t.Fatalf("the refusal must name the cause, got %q", cerr)
	}

	if g := s.Lookup(bounded.Token); g != nil && g.Uses != 0 {
		t.Fatalf("a charge that did not persist must not be counted, Uses=%d", g.Uses)
	}
}
