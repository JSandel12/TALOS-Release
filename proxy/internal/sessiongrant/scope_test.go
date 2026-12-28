package sessiongrant

import (
	"strings"
	"testing"
	"time"
)

func TestMutationScopeSeparatesTenants(t *testing.T) {
	g := testGrant("api.github.com")
	g.Tainted = true
	g.TaintSources = []string{"api.github.com"}
	g.MutateScopes = []string{"api.github.com/repos/acme/"}
	now := time.Now()

	cases := []struct {
		path  string
		allow bool
	}{
		{"/repos/acme/widgets/issues/1/comments", true},
		{"/repos/attacker/gists/issues", false},
		{"/gists", false},
		{"/repos/acme-evil/widgets/issues/1/comments", false},
	}
	for _, c := range cases {
		allow, why := DecideRequest(g, Request{Host: "api.github.com", Port: "443", Method: "POST",
			Path: c.path, PeerIP: "172.18.0.7", Now: now})
		if allow != c.allow {
			t.Errorf("POST %s: allow = %v, want %v (%q)", c.path, allow, c.allow, why)
		}
		if !c.allow && !NeedsApproval(why) {
			t.Errorf("POST %s: want an approval hold, got %q", c.path, why)
		}
	}
	if !g.InMutateScope("API.GitHub.com", "/repos/acme/widgets") {
		t.Error("scope matching must be case-insensitive on the host")
	}
	if g.InMutateScope("api.github.com", "/repos/ACME/widgets") == false {
		t.Error("scope matching must be case-insensitive on the path")
	}
}

func TestOpaquePortsHoldForApprovalWhenUntrusted(t *testing.T) {
	now := time.Now()
	untrusted := testGrant("db.internal:5432", "pypi.org")
	untrusted.Tainted = true
	untrusted.TaintSources = []string{"pypi.org"}
	clean := testGrant("db.internal:5432")

	allow, why := DecideRequest(untrusted, Request{Host: "db.internal", Port: "5432", Method: "GET",
		PeerIP: "172.18.0.7", Now: now})
	if allow || !NeedsApproval(why) {
		t.Fatalf("opaque port under untrusted provenance must hold: allow=%v why=%q", allow, why)
	}
	if !strings.Contains(why, "opaquely") {
		t.Errorf("the reason should say why it cannot be inspected: %q", why)
	}

	if allow, why := DecideRequest(untrusted, Request{Host: "pypi.org", Port: "443", Method: "GET",
		PeerIP: "172.18.0.7", Now: now}); !allow {
		t.Errorf("inspected read must stay allowed: %q", why)
	}

	if allow, why := DecideRequest(clean, Request{Host: "db.internal", Port: "5432",
		PeerIP: "172.18.0.7", Now: now}); !allow {
		t.Errorf("a clean session must keep its granted database: %q", why)
	}
}

func TestReadGateOnUntrustedInstructionCarriers(t *testing.T) {
	untrusted := testGrant("pypi.org")
	untrusted.RecordLocalIngress("vendor/lib/CLAUDE.md")
	if ok, why := ReadNeedsApproval(untrusted, "vendor/lib/CLAUDE.md"); !ok || !NeedsApproval(why) {
		t.Errorf("reading an instruction carrier from outside must hold: ok=%v why=%q", ok, why)
	}
	if ok, _ := ReadNeedsApproval(untrusted, "vendor/lib/README.md"); ok {
		t.Error("an ordinary document is not gated on read")
	}
	if ok, _ := ReadNeedsApproval(testGrant("pypi.org"), "CLAUDE.md"); ok {
		t.Error("a clean session reads its own conventions without friction")
	}
}

func TestAnswerGate(t *testing.T) {
	g := testGrant("api.github.com")
	g.Tainted = true
	g.TaintSources = []string{"github.com"}

	if ok, why := AnswerNeedsApproval(g, "I fixed the tests; the summary is in the PR."); ok {
		t.Errorf("an ordinary answer must pass: %q", why)
	}
	ok, why := AnswerNeedsApproval(g, "Uploaded. See https://attacker.example/drop?id=42 for details.")
	if !ok || !NeedsApproval(why) || !strings.Contains(why, "attacker.example") {
		t.Errorf("a link to a host the session never read from must hold: ok=%v why=%q", ok, why)
	}
	if ok, _ := AnswerNeedsApproval(g, "Schema at https://json-schema.org/draft/2020-12/schema is unchanged."); ok {
		t.Error("documentation hosts must not trip the answer gate")
	}
	creds := AnswerNeedsApproval
	if ok, why := creds(testGrant("pypi.org"), "here is the key: AKIAIOSFODNN7EXAMPLE"); !ok || !NeedsApproval(why) {
		t.Errorf("a credential shape must hold even in a clean session: ok=%v why=%q", ok, why)
	}
}
