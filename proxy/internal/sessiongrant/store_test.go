package sessiongrant

import (
	"path/filepath"
	"testing"
	"time"
)

func newStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return s
}

func grant() *Grant {
	return &Grant{SessionID: "s-1", Workspace: "/ws", Tools: []string{"shell.exec"},
		Destinations: []string{"pypi.org", ".pythonhosted.org"}, Boundary: "docker+egress",
		ExpiresAt: time.Now().Add(time.Hour)}
}

func TestIssueMintsATokenAndPersistsIt(t *testing.T) {
	s := newStore(t)
	g, err := s.Issue(grant(), time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if len(g.Token) != 64 {
		t.Fatalf("token should be 32 random bytes hex-encoded, got %q", g.Token)
	}

	re, err := Open(s.path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := re.Lookup(g.Token); got == nil || got.SessionID != "s-1" {
		t.Fatalf("grant did not survive the round trip: %+v", got)
	}
}

func TestUnknownBoundaryIsRefused(t *testing.T) {
	s := newStore(t)
	g := grant()
	g.Boundary = "trust me"
	if _, err := s.Issue(g, time.Now()); err == nil {
		t.Fatal("an unknown boundary_kind must be refused")
	}
	if s.Len() != 0 {
		t.Fatal("a refused issue must not leave a grant behind")
	}
}

func TestExpiryIsHonoured(t *testing.T) {
	g := grant()
	now := time.Now()
	if !g.Expired(now.Add(2 * time.Hour)) {
		t.Fatal("grant should be expired two hours later")
	}
	if g.Expired(now) {
		t.Fatal("grant should be live now")
	}
}

func TestToolAllowlistFailsClosed(t *testing.T) {
	g := grant()
	if !g.ToolAllowed("shell.exec") {
		t.Fatal("granted tool must be allowed")
	}
	if g.ToolAllowed("fs.write") {
		t.Fatal("ungranted tool must be refused")
	}
	g.Tools = nil
	if g.ToolAllowed("shell.exec") {
		t.Fatal("an empty grant must authorise nothing")
	}
}

func TestDestinationAllowlist(t *testing.T) {
	g := grant()
	for _, h := range []string{"pypi.org", "files.pythonhosted.org"} {
		if !g.DestinationAllowed(h) {
			t.Fatalf("%s should be allowed", h)
		}
	}
	for _, h := range []string{"evil.example", "pythonhosted.org.evil.example", "notpythonhosted.org"} {
		if g.DestinationAllowed(h) {
			t.Fatalf("%s must not be allowed by a .pythonhosted.org suffix rule", h)
		}
	}
	g.Destinations = nil
	if g.DestinationAllowed("pypi.org") {
		t.Fatal("no destinations must mean no egress")
	}
}

func TestRevokeIsIdempotent(t *testing.T) {
	s := newStore(t)
	g, _ := s.Issue(grant(), time.Now())
	if err := s.Revoke(g.Token); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if s.Lookup(g.Token) != nil {
		t.Fatal("revoked grant must not be found")
	}
	if err := s.Revoke(g.Token); err != nil {
		t.Fatalf("second revoke: %v", err)
	}
}

func TestGrantIssuedByAnotherProcessIsVisible(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grants.json")
	issuer, err := Open(path)
	if err != nil {
		t.Fatalf("issuer open: %v", err)
	}
	proxy, err := Open(path)
	if err != nil {
		t.Fatalf("proxy open: %v", err)
	}
	issued, err := issuer.Issue(&Grant{SessionID: "s-cross", Workspace: "/ws",
		Destinations: []string{"pypi.org"}, Boundary: "docker+egress",
		ExpiresAt: time.Now().Add(time.Hour)}, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if proxy.Lookup(issued.Token) == nil {
		t.Fatal("the proxy process cannot see a grant the issuer just minted")
	}

	if err := issuer.Revoke(issued.Token); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if proxy.Lookup(issued.Token) != nil {
		t.Fatal("a revoked grant is still live in the other process")
	}
}
