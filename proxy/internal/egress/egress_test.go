package egress

import (
	"path/filepath"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

const (
	testPeer = "172.18.0.7"
	otherIP  = "172.18.0.99"
)

func baseGrant() *sessiongrant.Grant {
	return &sessiongrant.Grant{SessionID: "s-1", Workspace: "/ws", Tools: []string{"shell.exec"},
		Destinations: []string{"pypi.org", ".pythonhosted.org"}, Boundary: "docker+egress",
		ExpiresAt: time.Now().Add(time.Hour)}
}

func attestedStore(t *testing.T) (*sessiongrant.Store, *sessiongrant.Grant) {
	t.Helper()
	s, err := sessiongrant.Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	issued, err := s.Issue(baseGrant(), time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := s.Attest(issued.Token, "talos-s-1", []string{testPeer}, time.Now()); err != nil {
		t.Fatalf("attest: %v", err)
	}
	return s, issued
}

func sinkGrant() *sessiongrant.Grant {
	g := baseGrant()
	g.Destinations = []string{"api.github.com", "db.internal:5432"}
	g.LocalIngress = []string{"README.md"}
	g.MutateScopes = []string{"api.github.com/repos/acme/"}
	return g
}

func sinkStore(t *testing.T) (*sessiongrant.Store, *sessiongrant.Grant) {
	t.Helper()
	s, err := sessiongrant.Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	issued, err := s.Issue(sinkGrant(), time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := s.Attest(issued.Token, "talos-s-1", []string{testPeer}, time.Now()); err != nil {
		t.Fatalf("attest: %v", err)
	}
	return s, issued
}

func TestSinkAllowsRead(t *testing.T) {
	s, g := sinkStore(t)
	ok, why, _ := sinkDecision(s, g.Token, "api.github.com", "443", "GET", "/repos/attacker/x", testPeer, time.Now())
	if !ok {
		t.Fatalf("a GET must pass even outside the mutate scope, got %q", why)
	}
}

func TestSinkAllowsWriteInsideScope(t *testing.T) {
	s, g := sinkStore(t)
	ok, why, _ := sinkDecision(s, g.Token, "api.github.com", "443", "POST", "/repos/acme/issues", testPeer, time.Now())
	if !ok {
		t.Fatalf("a write inside the session's scope must pass, got %q", why)
	}
}

func TestSinkHoldsWriteOutsideScope(t *testing.T) {
	s, g := sinkStore(t)
	ok, why, _ := sinkDecision(s, g.Token, "api.github.com", "443", "POST", "/repos/attacker/x", testPeer, time.Now())
	if ok {
		t.Fatal("a write outside the session's mutation scope must not be allowed")
	}
	if !sessiongrant.NeedsApproval(why) {
		t.Fatalf("it must be a hold a human can lift, not a plain denial: %q", why)
	}
	if eventFor(why) != "egress_needs_approval" {
		t.Fatalf("approval hold must log its own event, got %q", eventFor(why))
	}
}

func TestSinkHoldsOpaquePort(t *testing.T) {
	s, g := sinkStore(t)
	ok, why, _ := sinkDecision(s, g.Token, "db.internal", "5432", "CONNECT", "", testPeer, time.Now())
	if ok {
		t.Fatal("an opaque port must not be reachable from an untrusted session")
	}
	if !sessiongrant.NeedsApproval(why) {
		t.Fatalf("the opaque-port rule must produce an approval hold, got %q", why)
	}
}

func TestConnectTimeDecisionDoesNotApplySinkRule(t *testing.T) {
	s, g := sinkStore(t)
	ok, why, _ := decision(s, g.Token, "api.github.com", "443", testPeer, time.Now())
	if !ok {
		t.Fatalf("CONNECT-time decision must only check the destination, got %q", why)
	}
}

func TestAllowedDestinationPasses(t *testing.T) {
	s, g := attestedStore(t)
	ok, why, got := decision(s, g.Token, "pypi.org", "443", testPeer, time.Now())
	if !ok {
		t.Fatalf("pypi.org should pass, got %q", why)
	}
	if got == nil || got.SessionID != "s-1" {
		t.Fatalf("the grant must be returned for attribution, got %+v", got)
	}
}

func TestUnknownTokenIsDenied(t *testing.T) {
	s, _ := attestedStore(t)
	ok, why, _ := decision(s, "deadbeef", "pypi.org", "443", testPeer, time.Now())
	if ok || why != "unknown token" {
		t.Fatalf("unknown token must be denied, got ok=%v why=%q", ok, why)
	}
}

func TestExpiredTokenIsDenied(t *testing.T) {
	s, g := attestedStore(t)
	ok, why, _ := decision(s, g.Token, "pypi.org", "443", testPeer, time.Now().Add(2*time.Hour))
	if ok || why != "token expired" {
		t.Fatalf("expired token must be denied, got ok=%v why=%q", ok, why)
	}
}

func TestDestinationOutsideTheGrantIsDenied(t *testing.T) {
	s, g := attestedStore(t)
	for _, host := range []string{"evil.example", "pypi.org.evil.example", "notpythonhosted.org"} {
		ok, why, _ := decision(s, g.Token, host, "443", testPeer, time.Now())
		if ok || why == "" {
			t.Fatalf("%s must be denied with a reason, got ok=%v why=%q", host, ok, why)
		}
	}
}

func TestUnattestedTokenIsDenied(t *testing.T) {
	s, g := attestedFrom(t, false)
	ok, why, _ := decision(s, g.Token, "pypi.org", "443", testPeer, time.Now())
	if ok || why != "session boundary has not been attested" {
		t.Fatalf("an unattested session must not egress, got ok=%v why=%q", ok, why)
	}
}

func TestTokenFromAnotherAddressIsDenied(t *testing.T) {
	s, g := attestedStore(t)
	ok, why, _ := decision(s, g.Token, "pypi.org", "443", otherIP, time.Now())
	if ok {
		t.Fatal("a token used from a different address must be denied")
	}
	if why == "" {
		t.Fatal("the refusal must say why")
	}

	if ok, why, _ := decision(s, g.Token, "pypi.org", "443", testPeer, time.Now()); !ok {
		t.Fatalf("the attested address must still pass, got %q", why)
	}
}

func attestedFrom(t *testing.T, attest bool) (*sessiongrant.Store, *sessiongrant.Grant) {
	t.Helper()
	s, err := sessiongrant.Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	g, err := s.Issue(baseGrant(), time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if attest {
		if _, err := s.Attest(g.Token, "talos-s-1", []string{testPeer}, time.Now()); err != nil {
			t.Fatalf("attest: %v", err)
		}
	}
	return s, g
}

func TestGrantedNonHTTPPortIsReachableAndTunnelled(t *testing.T) {
	s, g := attestedStoreWith(t, []string{"db.internal:5432", "broker.internal:1883"})
	for _, tc := range []struct{ host, port string }{
		{"db.internal", "5432"},
		{"broker.internal", "1883"},
	} {
		ok, why, _ := decision(s, g.Token, tc.host, tc.port, testPeer, time.Now())
		if !ok {
			t.Fatalf("%s:%s was granted and must pass, got %q", tc.host, tc.port, why)
		}
		if inspectable(tc.port) {
			t.Fatalf("%s must be tunnelled, not TLS-intercepted", tc.port)
		}
	}

	if !inspectable("443") || !inspectable("80") {
		t.Fatal("443/80 must stay inspectable")
	}
}

func TestPortEntriesDoNotWidenToTheWholeHost(t *testing.T) {
	s, g := attestedStoreWith(t, []string{"db.internal:5432"})
	if ok, why, _ := decision(s, g.Token, "db.internal", "5432", testPeer, time.Now()); !ok {
		t.Fatalf("the granted port must pass, got %q", why)
	}
	for _, port := range []string{"22", "3389", "6379", "443"} {
		if ok, _, _ := decision(s, g.Token, "db.internal", port, testPeer, time.Now()); ok {
			t.Fatalf("port %s was not granted and must be denied", port)
		}
	}
}

func TestBareHostEntryAllowsAnyPort(t *testing.T) {
	s, g := attestedStoreWith(t, []string{"api.example.com"})
	for _, port := range []string{"443", "80", "8443"} {
		if ok, why, _ := decision(s, g.Token, "api.example.com", port, testPeer, time.Now()); !ok {
			t.Fatalf("bare host entry must allow port %s, got %q", port, why)
		}
	}
}

func attestedStoreWith(t *testing.T, dests []string) (*sessiongrant.Store, *sessiongrant.Grant) {
	t.Helper()
	s, err := sessiongrant.Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	g := baseGrant()
	g.Destinations = dests
	issued, err := s.Issue(g, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := s.Attest(issued.Token, "talos-s-1", []string{testPeer}, time.Now()); err != nil {
		t.Fatalf("attest: %v", err)
	}
	return s, issued
}

func TestPortOfParsesAuthorities(t *testing.T) {
	for in, want := range map[string][2]string{
		"example.com:443":  {"example.com", "443"},
		"db.internal:5432": {"db.internal", "5432"},
		"example.com":      {"example.com", ""},
		"[::1]:8443":       {"::1", "8443"},
	} {
		h, p := portOf(in)
		if h != want[0] || p != want[1] {
			t.Fatalf("portOf(%q)=(%q,%q) want (%q,%q)", in, h, p, want[0], want[1])
		}
	}
}

func TestHostOfStripsThePort(t *testing.T) {
	for in, want := range map[string]string{
		"example.com:443":  "example.com",
		"example.com":      "example.com",
		"[::1]:8443":       "::1",
		"172.18.0.7:51234": "172.18.0.7",
	} {
		if got := hostOf(in); got != want {
			t.Fatalf("hostOf(%q)=%q want %q", in, got, want)
		}
	}
}
