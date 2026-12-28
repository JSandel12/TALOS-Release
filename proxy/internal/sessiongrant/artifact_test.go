package sessiongrant

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/provenance"
)

func TestMaskVocabularyAndTheProvenanceBridge(t *testing.T) {
	if UntrustedRemote != 1 || SensitiveSecret != 2 || SensitiveRead != 4 || DynamicStaged != 8 || PII != 16 {
		t.Fatalf("the mask bits must mirror the reference: 1/2/4/8/16, got %d/%d/%d/%d/%d",
			UntrustedRemote, SensitiveSecret, SensitiveRead, DynamicStaged, PII)
	}
	cases := []struct {
		ours Mask
		want provenance.TaintSet
	}{
		{UntrustedRemote, provenance.UntrustedRemote},
		{SensitiveSecret, provenance.SensitiveSecret},
		{SensitiveRead, provenance.SensitiveSecret},
		{PII, provenance.SensitiveSecret},
		{DynamicStaged, provenance.DynamicStaged},
		{UntrustedRemote | DynamicStaged, provenance.UntrustedRemote | provenance.DynamicStaged},
	}
	for _, c := range cases {
		if got := c.ours.ToProvenance(); got != c.want {
			t.Errorf("%s.ToProvenance() = %d, want %d", c.ours, got, c.want)
		}
	}

	for _, taint := range []provenance.TaintSet{provenance.UntrustedRemote, provenance.SensitiveSecret,
		provenance.DynamicStaged, provenance.UntrustedRemote | provenance.SensitiveSecret | provenance.DynamicStaged} {
		if got := FromProvenance(taint).ToProvenance(); got != taint {
			t.Errorf("round trip for %d lost bits: %d", taint, got)
		}
	}
}

func TestMintTable(t *testing.T) {
	cases := []struct {
		name, tool, args string
		path             string
		want             Mask
	}{
		{"a write of ordinary source", "write_file", `{"path":"src/app.go","content":"package main"}`, "src/app.go", DynamicStaged},
		{"a write carrying a credential", "write_file",
			`{"path":"src/cfg.py","content":"KEY='AKIAIOSFODNN7EXAMPLE'"}`, "src/cfg.py", DynamicStaged | SensitiveSecret},
		{"a write to a sensitive name", "write_file", `{"path":"deploy/.env.prod","content":"x=1"}`, "deploy/.env.prod", DynamicStaged | SensitiveSecret},
		{"a redirect materialises a file", "bash", `{"command":"echo hi > out.txt"}`, "out.txt", DynamicStaged},
		{"a copy of a secret", "bash", `{"command":"cp /home/u/.ssh/id_rsa /tmp/k"}`, "/tmp/k", DynamicStaged | SensitiveSecret},
		{"an ordinary copy", "bash", `{"command":"cp README.md docs/README.md"}`, "docs/readme.md", DynamicStaged},
	}
	for _, c := range cases {
		got := MintFromTurn(c.tool, c.args)
		found := false
		for _, m := range got {
			if m.Path == c.path {
				found = true
				if m.Mask != c.want {
					t.Errorf("%s: mask for %q = %s, want %s", c.name, c.path, m.Mask, c.want)
				}
			}
		}
		if !found {
			t.Errorf("%s: no artifact minted for %q (got %+v)", c.name, c.path, got)
		}
	}
}

func TestCopyPropagatesTheMaskAndKeepsTheParent(t *testing.T) {
	g := &Grant{SessionID: "s"}
	g.MintArtifact("/home/u/.ssh/id_rsa", SensitiveSecret|SensitiveRead, "read_file", "")
	for _, m := range MintFromTurn("bash", `{"command":"cp /home/u/.ssh/id_rsa /tmp/key.bin"}`) {
		if m.Parent == "/home/u/.ssh/id_rsa" && m.Mask&SensitiveSecret != 0 {
			g.MintArtifact(m.Path, m.Mask|SensitiveRead, "bash", m.Parent)
		}
	}
	m, parent := g.ArtifactMask("/tmp/key.bin")
	if m&SensitiveSecret == 0 {
		t.Fatalf("the copy did not inherit the secret bit: %s", m)
	}
	if parent != "/home/u/.ssh/id_rsa" && g.Artifacts["/tmp/key.bin"].Parent != "/home/u/.ssh/id_rsa" {
		t.Fatalf("the lineage parent was not recorded: %+v", g.Artifacts["/tmp/key.bin"])
	}
}

func TestArtifactSinkRefusesADerivedSecret(t *testing.T) {
	g := &Grant{SessionID: "s"}
	g.MintArtifact("/tmp/key.bin", SensitiveSecret|SensitiveRead|DynamicStaged, "bash", "/home/u/.ssh/id_rsa")

	hit, why := g.ArtifactSink([]string{"/tmp/key.bin"}, "")
	if !hit {
		t.Fatal("an egress naming a secret artifact must be refused")
	}
	if !NeedsApproval(why) {
		t.Fatalf("the refusal must be an approval hold, not a plain denial: %q", why)
	}
	if !strings.Contains(why, "derived from") {
		t.Fatalf("the reason should name the lineage parent: %q", why)
	}

	g.MintArtifact("out.txt", DynamicStaged, "bash", "")
	if hit, why := g.ArtifactSink([]string{"out.txt"}, "hello"); hit {
		t.Fatalf("a staged non-secret must not be refused: %s", why)
	}
}

func TestArtifactMasksReachAnotherProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "grants.json")
	now := time.Now()
	s, err := Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	issued, err := s.Issue(&Grant{SessionID: "art", Workspace: "/ws", Boundary: "docker+egress",
		ExpiresAt: now.Add(time.Hour)}, now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := s.Attest(issued.Token, "b1", []string{"10.0.0.5"}, now); err != nil {
		t.Fatalf("attest: %v", err)
	}

	if err := s.MintArtifacts(issued.Token, "bash",
		`{"command":"cp /home/u/.ssh/id_rsa /tmp/key.bin"}`, now); err != nil {
		t.Fatalf("mint: %v", err)
	}

	fresh, err := Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	g := fresh.Lookup(issued.Token)
	if g == nil {
		t.Fatal("the grant is not visible to the second process")
	}
	m, parent := g.ArtifactMask("/tmp/key.bin")
	if m&(SensitiveSecret|SensitiveRead) == 0 {
		t.Fatalf("the mask did not survive the process boundary: %s", m)
	}
	if parent != "/home/u/.ssh/id_rsa" {
		t.Fatalf("the lineage parent did not survive either: %q", parent)
	}
	if hit, why := fresh.ArtifactSink(issued.Token, []string{"/tmp/key.bin"}, ""); !hit {
		t.Fatalf("the second process's sink did not refuse the derived secret: %s", why)
	}
}
