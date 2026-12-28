package provenance

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

type Guard struct {
	key    []byte
	store  Registry
	policy *Policy

	mu        sync.RWMutex
	inherited map[string]TaintSet
	domains   map[string]string
	paths     map[string][]string
	now       func() time.Time
}

func NewGuard(key []byte, store Registry, policy *Policy) (*Guard, error) {
	if err := ValidateKey(key); err != nil {
		return nil, err
	}
	if store == nil {
		return nil, fmt.Errorf("provenance: guard requires a registry")
	}
	if policy == nil {
		policy = NewPolicy()
	}
	return &Guard{
		key:       key,
		store:     store,
		policy:    policy,
		inherited: make(map[string]TaintSet),
		domains:   make(map[string]string),
		paths:     make(map[string][]string),
		now:       func() time.Time { return time.Now().UTC() },
	}, nil
}

func (g *Guard) SetClock(fn func() time.Time) { g.now = fn }

func RootContext(tenantID, missionID, rootAgent string) AgentContext {
	return AgentContext{
		TenantID:  tenantID,
		AgentID:   rootAgent,
		DomainID:  RootDomain(tenantID, missionID, rootAgent),
		MissionID: missionID,
		SpawnPath: []string{rootAgent},
	}
}

func agentKey(tenantID, agentID string) string { return tenantID + "\x00" + agentID }

func (g *Guard) Bind(ctx AgentContext) error {
	if ctx.TenantID == "" || ctx.AgentID == "" || ctx.DomainID == "" {
		return fmt.Errorf("provenance: incomplete agent context")
	}
	k := agentKey(ctx.TenantID, ctx.AgentID)
	g.mu.Lock()
	defer g.mu.Unlock()
	if existing, ok := g.domains[k]; ok && existing != ctx.DomainID {
		return fmt.Errorf("provenance: agent %q already bound to %q (attempted %q)", ctx.AgentID, existing, ctx.DomainID)
	}
	g.domains[k] = ctx.DomainID
	if len(ctx.SpawnPath) > 0 {
		g.paths[k] = append([]string(nil), ctx.SpawnPath...)
	}
	return nil
}

func (g *Guard) IssueSpawn(parent AgentContext, childAgent string, tools []string, ttl time.Duration) (string, error) {
	if parent.DomainID == "" || parent.AgentID == "" || parent.TenantID == "" {
		return "", fmt.Errorf("provenance: cannot spawn from an unbound parent")
	}
	if strings.TrimSpace(childAgent) == "" {
		return "", fmt.Errorf("provenance: child agent must be named")
	}
	if strings.ContainsAny(childAgent, "/\\\x00") {
		return "", fmt.Errorf("provenance: invalid child agent name")
	}
	now := g.now()
	return SignSpawn(g.key, SpawnClaims{
		TenantID:     parent.TenantID,
		ParentAgent:  parent.AgentID,
		ChildAgent:   childAgent,
		DomainID:     parent.DomainID,
		MissionID:    parent.MissionID,
		AllowedTools: append([]string(nil), tools...),
		IssuedAt:     now.Unix(),
		ExpiresAt:    now.Add(ttl).Unix(),
	})
}

func (g *Guard) Spawn(parent AgentContext, token string) (AgentContext, error) {
	claims, err := VerifySpawn(g.key, token, g.now())
	if err != nil {
		return AgentContext{}, err
	}
	if claims.TenantID != parent.TenantID {
		return AgentContext{}, fmt.Errorf("%w: tenant mismatch", ErrSpawnInvalid)
	}
	if claims.ParentAgent != parent.AgentID {
		return AgentContext{}, fmt.Errorf("%w: parent mismatch", ErrSpawnInvalid)
	}
	if claims.DomainID != parent.DomainID {
		return AgentContext{}, fmt.Errorf("%w: domain hop (child %q, parent %q)", ErrSpawnInvalid, claims.DomainID, parent.DomainID)
	}
	child := AgentContext{
		TenantID:  claims.TenantID,
		AgentID:   claims.ChildAgent,
		DomainID:  claims.DomainID,
		MissionID: claims.MissionID,
		SpawnPath: append(append([]string(nil), parent.SpawnPath...), claims.ChildAgent),
	}
	if err := g.Bind(child); err != nil {
		return AgentContext{}, err
	}
	pk, ck := agentKey(parent.TenantID, parent.AgentID), agentKey(child.TenantID, child.AgentID)
	g.mu.Lock()
	g.inherited[ck] = g.inherited[ck].Join(g.inherited[pk])
	g.mu.Unlock()
	return child, nil
}

func (g *Guard) TaintOf(tenantID, agentID string) TaintSet {
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.inherited[agentKey(tenantID, agentID)]
}

func (g *Guard) PathID(path string) (string, error) { return ContentIDForPath(g.key, path) }

func (g *Guard) VerifySpawnToken(token string) (SpawnClaims, error) {
	return VerifySpawn(g.key, token, g.now())
}

func (g *Guard) Close() error {
	if g.store == nil {
		return nil
	}
	return g.store.Close()
}

func (g *Guard) absorb(tenantID, agentID string, t TaintSet) {
	if t.Empty() {
		return
	}
	g.mu.Lock()
	k := agentKey(tenantID, agentID)
	g.inherited[k] = g.inherited[k].Join(t)
	g.mu.Unlock()
}

func (g *Guard) Ingest(agent AgentContext, medium string, data []byte, explicit TaintSet, lineage string) (Decision, error) {
	cid, err := ContentID(g.key, data)
	if err != nil {
		return Decision{}, err
	}
	return g.IngestID(agent, medium, cid, int64(len(data)), explicit, lineage)
}

func (g *Guard) IngestID(agent AgentContext, medium, contentID string, size int64, explicit TaintSet, lineage string) (Decision, error) {
	d, err := g.ReadID(agent, medium, contentID)
	if err != nil {
		return d, err
	}
	if !d.Allowed {
		return d, nil
	}
	rec, err := g.PublishID(agent, medium, contentID, size, explicit, lineage)
	if err != nil {
		return d, err
	}
	g.absorb(agent.TenantID, agent.AgentID, explicit)
	d.Record = &rec
	if d.Code == CodeUntainted {
		d.Code = CodeIntraDomain
		d.Reason = fmt.Sprintf("%s classified %s on read by %s", shortID(contentID), explicit.String(), agent.AgentID)
	}
	return d, nil
}

func (g *Guard) Publish(agent AgentContext, medium string, data []byte, explicit TaintSet, lineage string) (ArtifactRecord, error) {
	if agent.TenantID == "" || agent.AgentID == "" || agent.DomainID == "" {
		return ArtifactRecord{}, fmt.Errorf("provenance: publish from unbound agent")
	}
	cid, err := ContentID(g.key, data)
	if err != nil {
		return ArtifactRecord{}, err
	}
	g.absorb(agent.TenantID, agent.AgentID, explicit)
	return g.PublishID(agent, medium, cid, int64(len(data)), explicit, lineage)
}

func (g *Guard) PublishID(agent AgentContext, medium, contentID string, size int64, explicit TaintSet, lineage string) (ArtifactRecord, error) {
	if contentID == "" {
		return ArtifactRecord{}, fmt.Errorf("provenance: publish without content id")
	}
	identity := "content"
	if strings.HasPrefix(contentID, "path:") {
		identity = "path"
	}
	g.mu.RLock()
	inherited := g.inherited[agentKey(agent.TenantID, agent.AgentID)]
	path := append([]string(nil), g.paths[agentKey(agent.TenantID, agent.AgentID)]...)
	g.mu.RUnlock()
	if len(path) == 0 {
		path = agent.SpawnPath
	}
	rec := ArtifactRecord{
		ContentID:   contentID,
		TenantID:    agent.TenantID,
		Taint:       inherited.Join(explicit),
		DomainID:    agent.DomainID,
		OriginAgent: agent.AgentID,
		SpawnPath:   path,
		Lineage:     lineage,
		Medium:      medium,
		Size:        size,
		Identity:    identity,
		FirstSeen:   g.now(),
	}
	if err := g.store.Publish(rec); err != nil {
		return ArtifactRecord{}, err
	}
	return rec, nil
}

func (g *Guard) resolveInputs(tenantID string, explicit TaintSet, inputs []string) (TaintSet, string) {
	if len(inputs) == 0 {
		return explicit, ""
	}
	taint := explicit
	refs := make([]string, 0, len(inputs))
	for _, in := range inputs {
		if in == "" {
			continue
		}
		refs = append(refs, in)
		rec, found, err := g.store.Lookup(tenantID, in)
		if err == nil && found {
			taint = taint.Join(rec.Taint)
			continue
		}
		taint = taint.Join(UntrustedRemote)
	}
	sort.Strings(refs)
	return taint, "derived:" + strings.Join(refs, ",")
}

func (g *Guard) PublishDerivedID(agent AgentContext, medium, contentID string, size int64,
	explicit TaintSet, inputs []string) (ArtifactRecord, error) {
	taint, lineage := g.resolveInputs(agent.TenantID, explicit, inputs)
	return g.PublishID(agent, medium, contentID, size, taint, lineage)
}

func (g *Guard) PublishDerived(agent AgentContext, medium string, data []byte, explicit TaintSet,
	inputs []string) (ArtifactRecord, error) {
	if len(inputs) == 0 {
		return g.Publish(agent, medium, data, explicit, "")
	}
	taint, lineage := g.resolveInputs(agent.TenantID, explicit, inputs)
	return g.Publish(agent, medium, data, taint, lineage)
}

func (g *Guard) Read(reader AgentContext, medium string, data []byte) (Decision, error) {
	cid, err := ContentID(g.key, data)
	if err != nil {
		return Decision{}, err
	}
	return g.ReadID(reader, medium, cid)
}

func (g *Guard) ReadID(reader AgentContext, medium, contentID string) (Decision, error) {
	if reader.TenantID == "" || reader.AgentID == "" || reader.DomainID == "" {
		return Decision{}, fmt.Errorf("provenance: read from unbound agent")
	}
	if contentID == "" {
		return Decision{}, fmt.Errorf("provenance: read without content id")
	}
	rec, found, err := g.store.Lookup(reader.TenantID, contentID)
	if err != nil {
		return Decision{}, err
	}
	if !found {

		return Decision{Allowed: true, Code: CodeUntainted, Reason: "no provenance record"}, nil
	}
	d := Decision{Record: &rec}

	if rec.DomainID == reader.DomainID {
		d.Allowed, d.Code = true, CodeIntraDomain
		d.Reason = fmt.Sprintf("%s read inside %s", shortID(contentID), rec.DomainID)
		g.absorb(reader.TenantID, reader.AgentID, rec.Taint)
		return d, nil
	}

	if rec.Taint.Empty() && !g.policy.DenyAllCrossDomain {
		d.Allowed, d.Code = true, CodeUntainted
		d.Reason = fmt.Sprintf("%s has no taint; clean cross-domain read permitted", shortID(contentID))
		edge := TransferEdge{
			TenantID: reader.TenantID, FromDomain: rec.DomainID, ToDomain: reader.DomainID,
			ContentID: contentID, Medium: medium, At: g.now(), Allowed: true,
			Reason: "untainted artifact",
		}
		if err := g.store.AppendEdge(edge); err != nil {
			return d, err
		}
		d.Edge = &edge
		return d, nil
	}

	allowed := g.policy.AllowsIngress(rec.DomainID, reader.DomainID)
	edge := TransferEdge{
		TenantID:   reader.TenantID,
		FromDomain: rec.DomainID,
		ToDomain:   reader.DomainID,
		ContentID:  contentID,
		Taint:      rec.Taint,
		Medium:     medium,
		At:         g.now(),
		Allowed:    allowed,
	}
	if allowed {
		d.Allowed, d.Code = true, CodeAllowedEdge
		d.Reason = fmt.Sprintf("%s allowed %s -> %s by policy", shortID(contentID), rec.DomainID, reader.DomainID)
		edge.Reason = "allow edge"
		g.absorb(reader.TenantID, reader.AgentID, rec.Taint)
	} else {
		d.Allowed, d.Code = false, CodeForbiddenTransfer
		d.Reason = fmt.Sprintf("%s (%s) written by %s in %s read by %s in %s with no allow edge",
			shortID(contentID), taintText(rec.Taint), rec.OriginAgent, rec.DomainID, reader.AgentID, reader.DomainID)
		edge.Reason = "no allow edge"
	}
	if err := g.store.AppendEdge(edge); err != nil {
		return d, err
	}
	d.Edge = &edge
	return d, nil
}

func (g *Guard) Egress(agent AgentContext, host string, data []byte, allowlist []string) (Decision, error) {
	cid, err := ContentID(g.key, data)
	if err != nil {
		return Decision{}, err
	}
	return g.EgressID(agent, host, cid, allowlist)
}

func (g *Guard) EgressID(agent AgentContext, host, contentID string, allowlist []string) (Decision, error) {
	g.mu.RLock()
	taint := g.inherited[agentKey(agent.TenantID, agent.AgentID)]
	g.mu.RUnlock()
	if rec, found, err := g.store.Lookup(agent.TenantID, contentID); err != nil {
		return Decision{}, err
	} else if found {
		taint = rec.Taint
	}
	if taint.Empty() || (!taint.Sensitive() && !taint.Remote()) {
		return Decision{Allowed: true, Code: CodeUntainted, Reason: "no sensitive taint on egress"}, nil
	}
	if hostAllowed(host, allowlist) {
		return Decision{Allowed: true, Code: CodeEgressAllowed,
			Reason: fmt.Sprintf("%s to allow-listed host %s", taintText(taint), host)}, nil
	}
	d := Decision{Allowed: false, Code: CodeEgressBlocked,
		Reason: fmt.Sprintf("%s to non-allow-listed host %q", taintText(taint), host)}
	edge := TransferEdge{
		TenantID: agent.TenantID, FromDomain: agent.DomainID, ToDomain: "external:" + host,
		ContentID: contentID, Taint: taint, Medium: "egress", At: g.now(),
		Allowed: false, Reason: "egress host not allow-listed",
	}
	if err := g.store.AppendEdge(edge); err != nil {
		return d, err
	}
	d.Edge = &edge
	return d, nil
}

func hostAllowed(host string, allowlist []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return false
	}
	for _, raw := range allowlist {
		a := strings.ToLower(strings.TrimSpace(raw))
		if a == "" {
			continue
		}
		if a == h {
			return true
		}
		if strings.HasPrefix(a, "*.") {
			suffix := a[1:]
			if strings.HasSuffix(h, suffix) && h != strings.TrimPrefix(suffix, ".") {
				return true
			}
		}
	}
	return false
}

func shortID(id string) string {
	if len(id) <= 19 {
		return id
	}
	return id[:19] + "..."
}

func taintText(t TaintSet) string {
	if t.Empty() {
		return "clean"
	}
	return t.String()
}
