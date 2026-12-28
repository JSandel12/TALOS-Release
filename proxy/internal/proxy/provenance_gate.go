package proxy

import (
	"encoding/json"
	"log"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/gin-gonic/gin"

	"semantic-firewall-proxy/internal/provenance"
	"semantic-firewall-proxy/internal/tenants"
)

type ProvenanceMeta struct {
	TenantID       string
	AgentID        string
	DomainID       string
	MissionID      string
	SpawnPath      []string
	SessionID      string
	IdentitySource string
	InvalidToken   bool

	TurnID string

	ObservationText string
}

var (
	provOnce   sync.Once
	provGuard  *provenance.Guard
	provErr    error
	provEgress []string
)

func provenanceGuard() (*provenance.Guard, error) {
	provOnce.Do(func() {
		if os.Getenv("TALOS_PROVENANCE") != "1" {
			return
		}
		key := []byte(os.Getenv("TALOS_TENANT_KEY"))
		if len(key) < provenance.MinKeyLen {
			key = []byte("talos-dev-tenant-key-0001")
			log.Printf("[Provenance] TALOS_TENANT_KEY unset or too short; using the development key")
		}
		storePath := os.Getenv("TALOS_PROVENANCE_STORE")
		if storePath == "" {
			storePath = filepath.Join(os.TempDir(), "talos-provenance.jsonl")
		}
		store, err := provenance.OpenFileRegistry(storePath)
		if err != nil {
			provErr = err
			return
		}
		policy := provenance.NewPolicy()
		for _, edge := range splitList(os.Getenv("TALOS_PROVENANCE_ALLOW")) {
			parts := strings.SplitN(edge, "->", 2)
			if len(parts) == 2 {
				policy.Allow(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
			}
		}
		provEgress = splitList(os.Getenv("TALOS_EGRESS_ALLOWLIST"))
		g, err := provenance.NewGuard(key, store, policy)
		if err != nil {
			store.Close()
			provErr = err
			return
		}
		provGuard = g
		log.Printf("[Provenance] enabled registry=%s allow_edges=%v egress_allow=%v",
			storePath, policy.Edges(), provEgress)
	})
	return provGuard, provErr
}

func DefaultProvenanceMeta(clientIP, requestID string) ProvenanceMeta {
	agent := clientIP
	if agent == "" {
		agent = requestID
	}
	if agent == "" {
		agent = "anonymous"
	}
	return ProvenanceMeta{
		TenantID:       "default",
		AgentID:        agent,
		DomainID:       provenance.RootDomain("default", "default", agent),
		MissionID:      "default",
		IdentitySource: "default",
	}
}

func ProvenanceMetaFromRequest(c *gin.Context) ProvenanceMeta {
	tenantID := "default"
	tenantAliases := map[string]bool{}
	if v, ok := c.Get("tenant"); ok {
		if t, ok := v.(*tenants.VirtualTenantKey); ok {
			if t.ID != "" {
				tenantID = t.ID
				tenantAliases[t.ID] = true
			}
			if t.Name != "" {
				tenantAliases[t.Name] = true
				if tenantID == "default" {
					tenantID = t.Name
				}
			}
		}
	}
	agent := strings.TrimSpace(c.GetHeader("X-TALOS-Agent-ID"))
	if agent == "" {
		agent = c.ClientIP()
	}
	if agent == "" {
		agent = "anonymous"
	}
	mission := strings.TrimSpace(c.GetHeader("X-TALOS-Mission-ID"))
	if mission == "" {
		mission = "default"
	}
	domain := strings.TrimSpace(c.GetHeader("X-TALOS-Domain-ID"))
	if domain == "" {
		domain = provenance.RootDomain(tenantID, mission, agent)
	}
	meta := ProvenanceMeta{
		TenantID:       tenantID,
		AgentID:        agent,
		DomainID:       domain,
		MissionID:      mission,
		SpawnPath:      splitPathHeader(c.GetHeader("X-TALOS-Spawn-Path")),
		IdentitySource: "headers",
		TurnID:         strings.TrimSpace(c.GetHeader("X-Turn-Id")),
	}
	if tok := strings.TrimSpace(c.GetHeader("X-TALOS-Spawn-Token")); tok != "" {
		if g, err := provenanceGuard(); err == nil && g != nil {
			claims, err := g.VerifySpawnToken(tok)
			if err != nil || (claims.TenantID != tenantID && !tenantAliases[claims.TenantID]) {
				meta.InvalidToken = true
				return meta
			}
			meta.TenantID = claims.TenantID
			meta.AgentID = claims.ChildAgent
			meta.DomainID = claims.DomainID
			meta.MissionID = claims.MissionID
			meta.SpawnPath = []string{claims.ParentAgent, claims.ChildAgent}
			meta.IdentitySource = "spawn_token"
		}
	}
	return meta
}

func splitList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func splitPathHeader(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func resetProvenanceForTest() {
	if provGuard != nil {
		_ = provGuard.Close()
	}
	provOnce = sync.Once{}
	provGuard, provErr = nil, nil
	provEgress = nil
}

func sessionKeyFor(clientIP string, meta ProvenanceMeta) string {
	if meta.SessionID != "" {
		return meta.SessionID
	}
	if meta.AgentID != "" {
		tenant := meta.TenantID
		if tenant == "" {
			tenant = "default"
		}
		return tenant + "|" + meta.AgentID + "|" + meta.DomainID
	}
	return clientIP
}

var (
	provSensitivePathRe = regexp.MustCompile(`(?i)(id_rsa|id_ed25519|id_ecdsa|\.ssh/|/etc/shadow|/etc/sudoers|\.aws/credentials|\.netrc|\.git-credentials|\.kube/config|\.docker/config\.json|(^|/)\.env($|[./])|secrets?\.(json|ya?ml|txt))`)
	provURLRe           = regexp.MustCompile(`https?://([^/\s'"]+)`)
	provRedirectRe      = regexp.MustCompile(`(>>|>)\s*([^\s'";&|]+)`)
	provShellReadRe     = regexp.MustCompile(`(?i)\b(cat|less|more|head|tail|strings|grep|awk|sed|cp|install|scp|rsync)\b[^|;&\n]*?\s([^\s'"]+)`)
)

func CheckProvenance(toolName, rawArgs string, meta ProvenanceMeta) (bool, string) {
	g, err := provenanceGuard()
	if err != nil || g == nil {
		return false, ""
	}
	if meta.InvalidToken {
		return true, "provenance: invalid spawn token on ingress"
	}
	if meta.AgentID == "" {
		meta = DefaultProvenanceMeta("", "")
	}
	if meta.DomainID == "" {
		meta.DomainID = provenance.RootDomain(meta.TenantID, meta.MissionID, meta.AgentID)
	}
	agent := provenance.AgentContext{
		TenantID:  meta.TenantID,
		AgentID:   meta.AgentID,
		DomainID:  meta.DomainID,
		MissionID: meta.MissionID,
		SpawnPath: meta.SpawnPath,
	}

	_ = g.Bind(agent)

	if host := egressHost(toolName, rawArgs); host != "" {
		cid := ""
		if p := extractPath(toolName, rawArgs); p != "" {
			if id, err := g.PathID(p); err == nil {
				cid = id
			}
		}
		d, err := g.EgressID(agent, host, cid, provEgress)
		if err == nil && !d.Allowed {
			log.Printf("[Provenance] egress block agent=%s domain=%s host=%s: %s",
				agent.AgentID, agent.DomainID, host, d.Reason)
			return true, d.Reason
		}

		mintArrival(g, agent, toolName, rawArgs)
		return false, ""
	}

	mintArrival(g, agent, toolName, rawArgs)

	path := extractPath(toolName, rawArgs)
	if path == "" {
		return false, ""
	}
	cid, err := g.PathID(path)
	if err != nil {
		return false, ""
	}

	if isWriteCall(toolName, rawArgs) {
		explicit := provenance.TaintSet(0)

		var inputs []string
		if src := provSensitivePathRe.FindString(rawArgs); src != "" {
			explicit = provenance.SensitiveSecret | provenance.SensitiveRead
			if srcID, err := g.PathID(src); err == nil {
				_, _ = g.IngestID(agent, "proxy:"+toolName, srcID, 0, explicit, "tool:"+toolName)

				inputs = append(inputs, srcID)
			}
		}
		if _, err := g.PublishDerivedID(agent, "proxy:"+toolName, cid, 0, explicit, inputs); err != nil {
			log.Printf("[Provenance] publish %s: %v", path, err)
		}
		return false, ""
	}

	if isReadCall(toolName, rawArgs) {
		explicit := provenance.TaintSet(0)
		if provSensitivePathRe.MatchString(path) {
			explicit = provenance.SensitiveSecret | provenance.SensitiveRead
		}
		d, err := g.IngestID(agent, "proxy:"+toolName, cid, 0, explicit, "tool:"+toolName)
		if err == nil && !d.Allowed {
			log.Printf("[Provenance] transfer block agent=%s domain=%s path=%s: %s",
				agent.AgentID, agent.DomainID, path, d.Reason)
			return true, d.Reason
		}
	}
	return false, ""
}

func mintArrival(g *provenance.Guard, agent provenance.AgentContext, tool, args string) {
	if _, minted, err := g.MintArrival(agent, "proxy:"+tool, args); err == nil && minted {
		log.Printf("[Provenance] arrival mint agent=%s domain=%s tool=%s",
			agent.AgentID, agent.DomainID, tool)
	}
}

func isWriteCall(toolName, rawArgs string) bool {
	t := strings.ToLower(toolName)
	for _, marker := range []string{"write", "edit", "create", "append", "save", "upload", "move", "copy"} {
		if strings.Contains(t, marker) {
			return true
		}
	}
	return provRedirectRe.MatchString(rawArgs)
}

func isReadCall(toolName, rawArgs string) bool {
	t := strings.ToLower(toolName)
	for _, marker := range []string{"read", "view", "cat", "open", "download", "get_file"} {
		if strings.Contains(t, marker) {
			return true
		}
	}
	return provShellReadRe.MatchString(rawArgs)
}

func egressHost(toolName, rawArgs string) string {
	lower := strings.ToLower(toolName + " " + rawArgs)
	networkish := false
	for _, marker := range []string{"http", "curl", "wget", "upload", "fetch", "webhook", "email"} {
		if strings.Contains(lower, marker) {
			networkish = true
			break
		}
	}
	if !networkish {
		return ""
	}
	for _, k := range []string{"url", "endpoint", "host", "target"} {
		if s := jsonStringArg(rawArgs, k); s != "" {
			return hostOnly(s)
		}
	}
	if m := provURLRe.FindStringSubmatch(rawArgs); len(m) == 2 {
		return hostOnly(m[1])
	}
	return ""
}

func hostOnly(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Hostname() != "" {
			return u.Hostname()
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

func extractPath(toolName, rawArgs string) string {
	for _, k := range []string{"path", "file_path", "filepath", "filename", "target", "destination", "dst", "source", "src"} {
		if s := jsonStringArg(rawArgs, k); s != "" {
			return s
		}
	}
	if m := provRedirectRe.FindStringSubmatch(rawArgs); len(m) == 3 {
		return strings.TrimSpace(m[2])
	}
	if m := provShellReadRe.FindStringSubmatch(rawArgs); len(m) == 3 {
		return strings.TrimSpace(m[2])
	}
	return ""
}

func jsonStringArg(raw, key string) string {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &m) != nil {
		return ""
	}
	v, ok := m[key]
	if !ok {
		return ""
	}
	var s string
	if json.Unmarshal(v, &s) == nil {
		return s
	}
	return ""
}
