package sessiongrant

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTaintIsRecordedAndPersists(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grants.json")
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	g, err := s.Issue(&Grant{SessionID: "s-1", Workspace: "/ws", Boundary: "docker+egress",
		Destinations: []string{"docs.example", "git.example"},
		ExpiresAt:    time.Now().Add(time.Hour)}, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if err := s.MarkTaint(g.Token, "docs.example", time.Now()); err != nil {
		t.Fatalf("mark: %v", err)
	}

	if err := s.MarkTaint(g.Token, "docs.example", time.Now()); err != nil {
		t.Fatalf("mark again: %v", err)
	}

	other, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	got := other.Lookup(g.Token)
	if got == nil || !got.Tainted || len(got.TaintSources) != 1 || got.TaintSources[0] != "docs.example" {
		t.Fatalf("taint must survive a restart and stay de-duplicated, got %+v", got)
	}
}

func TestTaintStrictNarrowsEgress(t *testing.T) {
	now := time.Now()
	g := &Grant{SessionID: "s-1", Boundary: "docker+egress", BoundaryID: "talos-s-1",
		Destinations: []string{"docs.example", "paste.example"}, Attested: true,
		BoundaryAddrs: []string{"172.18.0.7"}, TaintStrict: true,
		ExpiresAt: now.Add(time.Hour)}

	if ok, why := Decide(g, "paste.example", "443", "172.18.0.7", now); !ok {
		t.Fatalf("before taint the granted host must pass, got %q", why)
	}
	g.Tainted, g.TaintSources = true, []string{"docs.example"}

	if ok, why := Decide(g, "docs.example", "443", "172.18.0.7", now); !ok {
		t.Fatalf("the source itself must stay reachable, got %q", why)
	}
	ok, why := Decide(g, "paste.example", "443", "172.18.0.7", now)
	if ok {
		t.Fatal("after reading docs.example, writing to paste.example must be refused")
	}

	for _, want := range []string{"not a source", "docs.example"} {
		if !containsStr(why, want) {
			t.Fatalf("reason %q should mention %q", why, want)
		}
	}
}

func TestTaintDoesNotRestrictByDefault(t *testing.T) {
	now := time.Now()
	g := &Grant{SessionID: "s-1", Boundary: "docker+egress", BoundaryID: "talos-s-1",
		Destinations: []string{"pypi.org", "github.com"}, Attested: true,
		BoundaryAddrs: []string{"172.18.0.7"}, Tainted: true, TaintSources: []string{"pypi.org"},
		ExpiresAt: now.Add(time.Hour)}
	if ok, why := Decide(g, "github.com", "443", "172.18.0.7", now); !ok {
		t.Fatalf("without TaintStrict, granted egress must pass, got %q", why)
	}
}

func containsStr(s, sub string) bool { return strings.Contains(s, sub) }
