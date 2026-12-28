package sessiongrant

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type parityCase struct {
	Name          string   `json:"name"`
	Dests         []string `json:"dests"`
	Host          string   `json:"host"`
	Port          string   `json:"port"`
	Peer          string   `json:"peer"`
	Attested      bool     `json:"attested"`
	Expired       bool     `json:"expired"`
	Tainted       bool     `json:"tainted"`
	TaintSources  []string `json:"taint_sources"`
	TaintStrict   bool     `json:"taint_strict"`
	Allow         bool     `json:"allow"`
	Reason        string   `json:"reason"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	LocalIngress  []string `json:"local_ingress"`
	WritePath     string   `json:"write_path"`
	WriteContent  string   `json:"write_content"`
	MutateScopes  []string `json:"mutate_scopes"`
	NeedsApproval bool     `json:"needs_approval"`
}

func TestPolicyMatchesSharedCaseTable(t *testing.T) {
	path := filepath.Join("..", "..", "..", "bench", "envelope_cases.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("shared case table not found (%v); run go test from the module root", err)
	}
	var doc struct {
		Cases []parityCase `json:"cases"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("the shared case table is empty — a parity test over nothing always passes")
	}
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	for _, c := range doc.Cases {
		t.Run(c.Name, func(t *testing.T) {
			g := &Grant{
				SessionID: "s-parity", Workspace: "/ws", Tools: []string{"shell.exec"},
				Destinations: c.Dests, Boundary: "docker+egress", BoundaryID: "talos-s-parity",
				Attested: c.Attested, BoundaryAddrs: []string{"172.18.0.7"},
				Tainted: c.Tainted, TaintSources: c.TaintSources, TaintStrict: c.TaintStrict,
				LocalIngress: c.LocalIngress, MutateScopes: c.MutateScopes,
			}
			if c.Expired {
				g.ExpiresAt = now.Add(-time.Minute)
			} else {
				g.ExpiresAt = now.Add(time.Hour)
			}
			var allow bool
			var why string
			if c.WritePath != "" {
				allow, why = WriteNeedsApprovalContent(g, c.WritePath, c.WriteContent)
			} else {
				method := c.Method
				if method == "" {
					method = "GET"
				}
				allow, why = DecideRequest(g, Request{Host: c.Host, Port: c.Port, Method: method,
					Path: c.Path, PeerIP: c.Peer, Now: now})
			}
			if allow != c.Allow {
				t.Fatalf("Decide(%q:%q from %s) = %v (%q), table says %v", c.Host, c.Port, c.Peer, allow, why, c.Allow)
			}
			if c.Reason != "" && !strings.Contains(why, c.Reason) {
				t.Fatalf("reason %q does not mention %q", why, c.Reason)
			}
			if c.NeedsApproval != NeedsApproval(why) {
				t.Fatalf("needs_approval = %v but the reason is %q", NeedsApproval(why), why)
			}
		})
	}
}
