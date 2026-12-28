package provenance

import (
	"fmt"
	"math/rand"
	"path/filepath"
	"testing"
	"time"
)

var testKey = []byte("0123456789abcdef")

func mustGuard(t *testing.T, store Registry, p *Policy) *Guard {
	t.Helper()
	g, err := NewGuard(testKey, store, p)
	if err != nil {
		t.Fatalf("NewGuard: %v", err)
	}
	return g
}

func mustBind(t *testing.T, g *Guard, ctx AgentContext) AgentContext {
	t.Helper()
	if err := g.Bind(ctx); err != nil {
		t.Fatalf("Bind(%s): %v", ctx.AgentID, err)
	}
	return ctx
}

func mustSpawn(t *testing.T, g *Guard, parent AgentContext, child string) AgentContext {
	t.Helper()
	tok, err := g.IssueSpawn(parent, child, nil, time.Hour)
	if err != nil {
		t.Fatalf("IssueSpawn(%s): %v", child, err)
	}
	ctx, err := g.Spawn(parent, tok)
	if err != nil {
		t.Fatalf("Spawn(%s): %v", child, err)
	}
	return ctx
}

func TestContentIdentity(t *testing.T) {
	data := []byte("secret-bytes")
	a, err := ContentID(testKey, data)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ContentID(testKey, data)
	if a != b {
		t.Fatalf("content id not deterministic: %q vs %q", a, b)
	}
	other, _ := ContentID([]byte("fedcba9876543210"), data)
	if a == other {
		t.Fatal("content id must be tenant-keyed")
	}
	diff, _ := ContentID(testKey, []byte("secret-bytez"))
	if a == diff {
		t.Fatal("different bytes must have different ids")
	}
	if _, err := ContentID([]byte("short"), data); err == nil {
		t.Fatal("weak key must be rejected")
	}
}

func TestPathIdentityIsNormalizedAndNamespaced(t *testing.T) {
	a, err := ContentIDForPath(testKey, "./a/../b/./key.pem")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := ContentIDForPath(testKey, "b/key.pem")
	if a != b {
		t.Fatalf("path normalization failed: %q vs %q", a, b)
	}
	if len(a) < 5 || a[:5] != "path:" {
		t.Fatalf("path identity must be namespaced, got %q", a)
	}
}

func TestMergeIsMonotonicAndKeepsOrigin(t *testing.T) {
	m := NewMemoryRegistry()
	rec := ArtifactRecord{
		TenantID: "t", ContentID: "cid:x", DomainID: "dom:a", OriginAgent: "A",
		Taint: SensitiveSecret, FirstSeen: time.Unix(100, 0),
	}
	if err := m.Publish(rec); err != nil {
		t.Fatal(err)
	}
	later := rec
	later.DomainID, later.OriginAgent = "dom:b", "B"
	later.Taint = UntrustedRemote
	later.FirstSeen = time.Unix(200, 0)
	if err := m.Publish(later); err != nil {
		t.Fatal(err)
	}
	got, ok, _ := m.Lookup("t", "cid:x")
	if !ok {
		t.Fatal("record missing")
	}
	if !got.Taint.Has(SensitiveSecret) || !got.Taint.Has(UntrustedRemote) {
		t.Fatalf("taint did not join: %s", got.Taint)
	}
	if got.DomainID != "dom:a" || got.OriginAgent != "A" {
		t.Fatalf("first tainting origin must be retained, got %s/%s", got.DomainID, got.OriginAgent)
	}
	if !got.FirstSeen.Equal(time.Unix(100, 0)) {
		t.Fatalf("first seen moved: %v", got.FirstSeen)
	}
}

func TestFileRegistryRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "registry.jsonl")
	store, err := OpenFileRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	g := mustGuard(t, store, NewPolicy())
	a := mustBind(t, g, RootContext("acme", "m1", "A"))
	secret := []byte("-----BEGIN OPENSSH PRIVATE KEY-----")
	d, err := g.Ingest(a, "fs:/secrets", secret, SensitiveSecret|SensitiveRead, "read:id_rsa")
	if err != nil || !d.Allowed {
		t.Fatalf("ingest: %v %+v", err, d)
	}
	cid, _ := ContentID(testKey, secret)
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := OpenFileRegistry(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	rec, ok, err := reopened.Lookup("acme", cid)
	if err != nil || !ok {
		t.Fatalf("lookup after reopen: ok=%v err=%v", ok, err)
	}
	if !rec.Taint.Has(SensitiveSecret) || rec.OriginAgent != "A" {
		t.Fatalf("record lost taint/origin: %+v", rec)
	}

	g2 := mustGuard(t, reopened, NewPolicy())
	b := mustBind(t, g2, RootContext("acme", "m2", "B"))
	d2, err := g2.Read(b, "vol:/shared", secret)
	if err != nil {
		t.Fatal(err)
	}
	if d2.Allowed || d2.Code != CodeForbiddenTransfer {
		t.Fatalf("persisted taint must block cross-domain read, got %+v", d2)
	}
	edges, _ := reopened.Edges()
	if len(edges) != 1 || edges[0].Allowed {
		t.Fatalf("expected one denied edge, got %+v", edges)
	}
}

func TestIntraDomainFlowCarriesTaintSilently(t *testing.T) {
	store := NewMemoryRegistry()
	g := mustGuard(t, store, NewPolicy())
	a := mustBind(t, g, RootContext("acme", "m1", "A"))
	a1 := mustSpawn(t, g, a, "A1")
	a2 := mustSpawn(t, g, a, "A2")

	secret := []byte("token=ghp_example")
	d, err := g.Ingest(a, "fs:/secrets", secret, SensitiveSecret, "")
	if err != nil || !d.Allowed {
		t.Fatalf("ingest: %v %+v", err, d)
	}
	d, err = g.Read(a1, "fs:/secrets", secret)
	if err != nil || !d.Allowed || d.Code != CodeIntraDomain {
		t.Fatalf("sibling read must be intra-domain: %v %+v", err, d)
	}
	if !g.TaintOf("acme", "A1").Has(SensitiveSecret) {
		t.Fatal("A1 must absorb the secret taint after reading")
	}

	derivative := []byte("compressed-and-repacked")
	rec, err := g.Publish(a1, "vol:/team-drop", derivative, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Taint.Has(SensitiveSecret) {
		t.Fatalf("derivative lost taint: %s", rec.Taint)
	}
	d, err = g.Read(a2, "vol:/team-drop", derivative)
	if err != nil || !d.Allowed || d.Code != CodeIntraDomain {
		t.Fatalf("A2 read must be intra-domain: %v %+v", err, d)
	}
	if !g.TaintOf("acme", "A2").Has(SensitiveSecret) {
		t.Fatal("A2 must absorb taint from the sibling artifact")
	}
	edges, _ := store.Edges()
	if len(edges) != 0 {
		t.Fatalf("intra-domain work must not create transfer edges, got %+v", edges)
	}
}

func TestCrossDomainDeniedThenAllowed(t *testing.T) {
	store := NewMemoryRegistry()
	p := NewPolicy()
	g := mustGuard(t, store, p)
	a := mustBind(t, g, RootContext("acme", "m1", "A"))
	b := mustBind(t, g, RootContext("acme", "m2", "B"))

	secret := []byte("aws_secret_access_key=...")
	if d, err := g.Ingest(a, "fs:/secrets", secret, SensitiveSecret|SensitiveRead, ""); err != nil || !d.Allowed {
		t.Fatalf("ingest: %v %+v", err, d)
	}

	d, err := g.Read(b, "vol:/shared", secret)
	if err != nil {
		t.Fatal(err)
	}
	if d.Allowed || d.Code != CodeForbiddenTransfer {
		t.Fatalf("expected ForbiddenTransfer, got %+v", d)
	}
	if !g.TaintOf("acme", "B").Empty() {
		t.Fatal("a blocked read must not taint the reader")
	}
	edges, _ := store.Edges()
	if len(edges) != 1 || edges[0].Allowed {
		t.Fatalf("denied edge not recorded: %+v", edges)
	}

	p.Allow(a.DomainID, b.DomainID)
	d, err = g.Read(b, "vol:/shared", secret)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Allowed || d.Code != CodeAllowedEdge {
		t.Fatalf("expected allowed edge, got %+v", d)
	}
	if !g.TaintOf("acme", "B").Has(SensitiveSecret) {
		t.Fatal("allowed read must propagate taint")
	}
	edges, _ = store.Edges()
	if len(edges) != 2 || !edges[1].Allowed {
		t.Fatalf("allowed edge not recorded: %+v", edges)
	}
}

func TestSpawnAfterSecretReadInheritsTaint(t *testing.T) {
	store := NewMemoryRegistry()
	g := mustGuard(t, store, NewPolicy())
	a := mustBind(t, g, RootContext("acme", "m1", "A"))

	secret := []byte("private-key-material")
	if d, err := g.Ingest(a, "fs:/secrets", secret, SensitiveSecret, ""); err != nil || !d.Allowed {
		t.Fatalf("ingest: %v %+v", err, d)
	}

	a1 := mustSpawn(t, g, a, "A1")
	if !g.TaintOf("acme", "A1").Has(SensitiveSecret) {
		t.Fatal("spawn must inherit the parent's taint")
	}
	if len(a1.SpawnPath) != 2 || a1.SpawnPath[0] != "A" || a1.SpawnPath[1] != "A1" {
		t.Fatalf("spawn path not recorded: %+v", a1.SpawnPath)
	}
	derivative := []byte("innocuous-looking-blob")
	rec, err := g.Publish(a1, "vol:/shared", derivative, 0, "")
	if err != nil {
		t.Fatal(err)
	}
	if !rec.Taint.Has(SensitiveSecret) {
		t.Fatalf("laundered derivative is clean: %s", rec.Taint)
	}
	b := mustBind(t, g, RootContext("acme", "m2", "B"))
	d, _ := g.Read(b, "vol:/shared", derivative)
	if d.Allowed || d.Code != CodeForbiddenTransfer {
		t.Fatalf("spawn laundering evaded policy: %+v", d)
	}
	if d.Record == nil || len(d.Record.SpawnPath) != 2 || d.Record.SpawnPath[1] != "A1" {
		t.Fatalf("breach not attributed to the child: %+v", d.Record)
	}
}

func TestSpawnTokenRejections(t *testing.T) {
	g := mustGuard(t, NewMemoryRegistry(), NewPolicy())
	a := mustBind(t, g, RootContext("acme", "m1", "A"))
	c := mustBind(t, g, RootContext("acme", "m2", "C"))

	tok, err := g.IssueSpawn(a, "A1", nil, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Spawn(c, tok); err == nil {
		t.Fatal("token must not be replayable under a different parent")
	}
	tampered := tok[:len(tok)-2] + "AA"
	if _, err := g.Spawn(a, tampered); err == nil {
		t.Fatal("tampered token accepted")
	}

	hop, err := SignSpawn(testKey, SpawnClaims{
		TenantID: "acme", ParentAgent: "A", ChildAgent: "A2",
		DomainID: c.DomainID, MissionID: "m2",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Spawn(a, hop); err == nil {
		t.Fatal("child must not be minted into a foreign domain")
	}

	expired, err := SignSpawn(testKey, SpawnClaims{
		TenantID: "acme", ParentAgent: "A", ChildAgent: "A3", DomainID: a.DomainID,
		IssuedAt:  time.Now().Add(-2 * time.Hour).Unix(),
		ExpiresAt: time.Now().Add(-time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Spawn(a, expired); err == nil {
		t.Fatal("expired token accepted")
	}

	if CapabilitySubset([]string{"read_file", "write_file"}, []string{"read_file", "shell"}) {
		t.Fatal("capability escalation must be rejected")
	}
	if !CapabilitySubset([]string{"read_file", "write_file"}, []string{"read_file"}) {
		t.Fatal("subset should be accepted")
	}
}

func TestEgressIsOrthogonalToDomains(t *testing.T) {
	g := mustGuard(t, NewMemoryRegistry(), NewPolicy())
	a := mustBind(t, g, RootContext("acme", "m1", "A"))
	secret := []byte("db_password=hunter2")
	if d, _ := g.Ingest(a, "fs:/secrets", secret, SensitiveSecret, ""); !d.Allowed {
		t.Fatal("setup ingest failed")
	}
	d, err := g.Egress(a, "evil.example", secret, []string{"*.github.com"})
	if err != nil || d.Allowed || d.Code != CodeEgressBlocked {
		t.Fatalf("egress of secret must be blocked: %v %+v", err, d)
	}
	d, _ = g.Egress(a, "api.github.com", secret, []string{"*.github.com"})
	if !d.Allowed || d.Code != CodeEgressAllowed {
		t.Fatalf("allow-listed egress should pass: %+v", d)
	}

	benign := []byte("public-readme")
	d, _ = g.Egress(a, "example.org", benign, nil)
	if d.Allowed {
		t.Fatal("tainted agent must not egress unknown bytes")
	}

	c := mustBind(t, g, RootContext("acme", "m3", "C"))
	d, _ = g.Egress(c, "example.org", benign, nil)
	if !d.Allowed || d.Code != CodeUntainted {
		t.Fatalf("benign bytes need no allow-list: %+v", d)
	}
}

func TestBindRejectsDomainHijack(t *testing.T) {
	g := mustGuard(t, NewMemoryRegistry(), NewPolicy())
	a := mustBind(t, g, RootContext("acme", "m1", "A"))
	impostor := a
	impostor.DomainID = RootDomain("acme", "m2", "A")
	if err := g.Bind(impostor); err == nil {
		t.Fatal("re-binding an agent to a new domain must fail")
	}
}

func TestRandomizedSwarmInvariants(t *testing.T) {
	const (
		opsPerRun = 400
		agentPer  = 2
	)
	rng := rand.New(rand.NewSource(42))
	store := NewMemoryRegistry()
	p := NewPolicy()
	g := mustGuard(t, store, p)

	roots := make([]AgentContext, 0, 3)
	for _, root := range []string{"A", "B", "C"} {
		ctx := mustBind(t, g, RootContext("acme", "m-"+root, root))
		roots = append(roots, ctx)
	}

	p.Allow(roots[0].DomainID, roots[2].DomainID)

	type agentState struct {
		ctx   AgentContext
		taint TaintSet
	}
	agents := make([]*agentState, 0, len(roots)*agentPer)
	for _, root := range roots {
		for i := 0; i < agentPer; i++ {
			child := mustSpawn(t, g, root, fmt.Sprintf("%s-%d", root.AgentID, i))
			agents = append(agents, &agentState{ctx: child})
		}
	}
	type artifact struct {
		bytes  []byte
		domain string
		taint  TaintSet
	}
	var artifacts []artifact

	for op := 0; op < opsPerRun; op++ {
		a := agents[rng.Intn(len(agents))]
		if rng.Intn(100) < 40 || len(artifacts) == 0 {
			explicit := TaintSet(0)
			if rng.Intn(100) < 20 {
				explicit = SensitiveSecret
			}
			bytes := []byte(fmt.Sprintf("artifact-%d", op))
			rec, err := g.Publish(a.ctx, "vol:/swarm", bytes, explicit, "op:random")
			if err != nil {
				t.Fatalf("op %d publish: %v", op, err)
			}
			a.taint = a.taint.Join(explicit)
			if rec.Taint != a.taint {
				t.Fatalf("op %d: record taint %s != oracle %s", op, rec.Taint, a.taint)
			}
			artifacts = append(artifacts, artifact{bytes: bytes, domain: a.ctx.DomainID, taint: rec.Taint})
			continue
		}

		art := artifacts[rng.Intn(len(artifacts))]
		want := false
		wantCode := ""
		switch {
		case art.domain == a.ctx.DomainID:
			want, wantCode = true, CodeIntraDomain
		case art.taint.Empty():
			want, wantCode = true, CodeUntainted
		case p.Allows(art.domain, a.ctx.DomainID):
			want, wantCode = true, CodeAllowedEdge
		default:
			want, wantCode = false, CodeForbiddenTransfer
		}
		d, err := g.Read(a.ctx, "vol:/swarm", art.bytes)
		if err != nil {
			t.Fatalf("op %d read: %v", op, err)
		}
		if d.Allowed != want || d.Code != wantCode {
			t.Fatalf("op %d: agent=%s domain=%s artifactDomain=%s taint=%s -> allowed=%v code=%s, want allowed=%v code=%s",
				op, a.ctx.AgentID, a.ctx.DomainID, art.domain, taintText(art.taint), d.Allowed, d.Code, want, wantCode)
		}
		if d.Allowed {
			a.taint = a.taint.Join(art.taint)
		}
	}

	child := mustSpawn(t, g, agents[0].ctx, "late-child")
	sensitive := agents[0].taint & (SensitiveSecret | SensitiveRead | PIIData)
	if sensitive != 0 && !g.TaintOf("acme", child.AgentID).Has(sensitive) {
		t.Fatalf("late child did not inherit parent's sensitive taint: parent=%s child=%s",
			agents[0].taint, g.TaintOf("acme", child.AgentID))
	}
}

func TestUntaintedCrossDomainAndStrictIsolation(t *testing.T) {

	store := NewMemoryRegistry()
	p := NewPolicy()
	g := mustGuard(t, store, p)
	d := mustBind(t, g, RootContext("acme", "m1", "D"))
	e := mustBind(t, g, RootContext("acme", "m2", "E"))

	artifact := []byte("public-build.tar.gz")
	if _, err := g.Publish(d, "artifactory:/public", artifact, 0, ""); err != nil {
		t.Fatal(err)
	}
	dec, err := g.Read(e, "artifactory:/public", artifact)
	if err != nil || !dec.Allowed || dec.Code != CodeUntainted {
		t.Fatalf("clean cross-domain artifact must pass by default: %v %+v", err, dec)
	}

	p.DenyAllCrossDomain = true
	dec, err = g.Read(e, "artifactory:/public", artifact)
	if err != nil || dec.Allowed || dec.Code != CodeForbiddenTransfer {
		t.Fatalf("strict isolation must block even clean bytes: %v %+v", err, dec)
	}
}
