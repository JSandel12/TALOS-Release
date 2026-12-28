package sessiongrant

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var KnownBoundaries = map[string]bool{
	"bwrap":         true,
	"docker+none":   true,
	"docker+egress": true,
	"wsl2+netns":    true,
	"sandbox-exec":  true,
	"nefilter":      true,
	"microvm":       true,
}

type Grant struct {
	Token     string    `json:"token"`
	SessionID string    `json:"session_id"`
	ExpiresAt time.Time `json:"expires_at"`
	Workspace string    `json:"workspace"`
	Tools     []string  `json:"allowed_tools"`

	MCPTools     map[string][]string `json:"mcp_tools,omitempty"`
	Destinations []string            `json:"allowed_destinations,omitempty"`
	Boundary     string              `json:"boundary_kind"`
	BoundaryID   string              `json:"boundary_id,omitempty"`

	Attested   bool      `json:"attested"`
	AttestedAt time.Time `json:"attested_at,omitempty"`

	BoundaryAddrs []string `json:"boundary_addrs,omitempty"`

	MaxUses int `json:"max_uses,omitempty"`

	Uses int `json:"uses,omitempty"`

	TaintSources []string `json:"taint_sources,omitempty"`
	Tainted      bool     `json:"tainted,omitempty"`

	TaintStrict bool `json:"taint_strict,omitempty"`

	LocalIngress []string `json:"local_ingress,omitempty"`

	InstructionFiles []string `json:"instruction_files,omitempty"`

	MutateScopes []string  `json:"mutate_scopes,omitempty"`
	IssuedAt     time.Time `json:"issued_at"`

	Artifacts map[string]Artifact `json:"artifacts,omitempty"`
}

func (g *Grant) Expired(now time.Time) bool {
	return !g.ExpiresAt.IsZero() && now.After(g.ExpiresAt)
}

func (g *Grant) PeerAllowed(peerIP string) bool {
	if len(g.BoundaryAddrs) == 0 {
		return false
	}
	peer := net.ParseIP(strings.Trim(peerIP, "[]"))
	if peer == nil {
		return false
	}
	for _, a := range g.BoundaryAddrs {
		if ip := net.ParseIP(a); ip != nil && ip.Equal(peer) {
			return true
		}
	}
	return false
}

func (g *Grant) AllowedEndpoint(host, port string) bool {
	if port == "" {
		return g.DestinationAllowed(host)
	}
	for _, d := range g.Destinations {
		if d == "*" {
			return true
		}
		dh, dp := splitHostPort(d)
		if dp != "" && dp != port {
			continue
		}
		if dh == host {
			return true
		}

		if strings.HasPrefix(dh, ".") && strings.HasSuffix(host, dh) && len(host) > len(dh) {
			return true
		}
	}
	return false
}

func splitHostPort(entry string) (string, string) {
	if strings.HasPrefix(entry, "[") {
		if i := strings.LastIndex(entry, "]"); i > 0 {
			host := entry[1:i]
			if rest := entry[i+1:]; strings.HasPrefix(rest, ":") {
				return host, rest[1:]
			}
			return host, ""
		}
	}
	if i := strings.LastIndex(entry, ":"); i > 0 && !strings.Contains(entry[i+1:], ":") {
		return entry[:i], entry[i+1:]
	}
	return entry, ""
}

func LocalEndpoint(host string) (string, bool) {
	h := strings.ToLower(strings.Trim(strings.TrimSuffix(host, "."), "[]"))
	switch h {
	case "":
		return "empty host", true
	case "localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback":
		return "loopback alias " + h, true
	case "host.docker.internal", "gateway.docker.internal", "kubernetes.docker.internal":
		return "host-gateway alias " + h, true
	case "metadata", "metadata.google.internal", "instance-data":
		return "cloud metadata alias " + h, true
	}
	if ip := net.ParseIP(h); ip != nil {
		switch {
		case ip.IsLoopback():
			return "loopback address " + h, true
		case ip.IsUnspecified():
			return "unspecified address " + h, true
		case ip.IsLinkLocalUnicast(), ip.IsLinkLocalMulticast():
			return "link-local address " + h, true
		}
	}

	return "", false
}

func (g *Grant) ToolAllowed(tool string) bool {
	ok, _ := AllowedTool(g.Tools, g.MCPTools, tool)
	return ok
}

func (g *Grant) ToolDenied(tool string) (bool, string) {
	return AllowedTool(g.Tools, g.MCPTools, tool)
}

func (g *Grant) DestinationAllowed(host string) bool {
	if len(g.Destinations) == 0 {
		return false
	}
	for _, d := range g.Destinations {
		if d == "*" || d == host {
			return true
		}

		if strings.HasPrefix(d, ".") && strings.HasSuffix(host, d) && len(host) > len(d) {
			return true
		}
	}
	return false
}

var Profiles = map[string][]string{
	"offline": {},
	"install": {
		"registry.npmjs.org", "npmjs.org", "nodejs.org",
		"pypi.org", ".pythonhosted.org", "files.pythonhosted.org",
		"proxy.golang.org", "sum.golang.org", "storage.googleapis.com",
		"repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org",
		"crates.io", ".crates.io", "index.crates.io", "static.crates.io",
		"rubygems.org", ".rubygems.org",
		"packages.microsoft.com", "api.nuget.org", ".nuget.org",
		"dl-cdn.alpinelinux.org", ".debian.org", "archive.ubuntu.com", "security.ubuntu.com",
	},
	"dev": {

		"registry.npmjs.org", "npmjs.org", "nodejs.org",
		"pypi.org", ".pythonhosted.org", "files.pythonhosted.org",
		"proxy.golang.org", "sum.golang.org", "storage.googleapis.com",
		"repo.maven.apache.org", "repo1.maven.org", "plugins.gradle.org",
		"crates.io", ".crates.io", "index.crates.io", "static.crates.io",
		"rubygems.org", ".rubygems.org",
		"packages.microsoft.com", "api.nuget.org", ".nuget.org",
		"dl-cdn.alpinelinux.org", ".debian.org", "archive.ubuntu.com", "security.ubuntu.com",
		"github.com", "api.github.com", ".githubusercontent.com", "codeload.github.com",
		"gitlab.com", ".gitlab.com",
		"docs.python.org", ".readthedocs.io", ".mozilla.org", "developer.mozilla.org",
		"stackoverflow.com", ".stackexchange.com",
	},
}

func ExpandProfile(name string) ([]string, bool) {
	d, ok := Profiles[name]
	if !ok {
		return nil, false
	}
	out := make([]string, len(d))
	copy(out, d)
	return out, true
}

func ProfileNames() []string {
	out := make([]string, 0, len(Profiles))
	for k := range Profiles {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func (g *Grant) IsTaintSource(host string) bool {
	for _, s := range g.TaintSources {
		if s == host {
			return true
		}
	}
	return false
}

func Decide(g *Grant, host, port, peerIP string, now time.Time) (bool, string) {
	if g == nil {
		return false, "unknown token"
	}
	if g.Expired(now) {
		return false, "token expired"
	}
	if !g.Attested {
		return false, "session boundary has not been attested"
	}
	if !g.PeerAllowed(peerIP) {
		return false, fmt.Sprintf("request came from %s, which is not the attested boundary %v",
			peerIP, g.BoundaryAddrs)
	}
	if !g.AllowedEndpoint(host, port) {
		if port != "" {
			return false, fmt.Sprintf("%s:%s is not in this session's allowlist", host, port)
		}
		return false, fmt.Sprintf("destination %q is not in this session's allowlist", host)
	}

	if why, local := LocalEndpoint(host); local {
		return false, fmt.Sprintf("%s is refused: %s — the chokepoint would dial its own namespace, not the "+
			"session's", host, why)
	}

	if g.TaintStrict && g.Tainted && !g.IsTaintSource(host) {
		return false, fmt.Sprintf("%s is not a source this session has read from (tainted by %v); "+
			"ingress taint is enforced for this grant", host, g.TaintSources)
	}
	return true, ""
}

func (s *Store) Consume(token string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	g, ok := s.byTok[token]
	if !ok {
		return fmt.Errorf("unknown token")
	}
	if g.Expired(now) {
		return fmt.Errorf("token expired")
	}
	if g.MaxUses > 0 && g.Uses >= g.MaxUses {
		return fmt.Errorf("credential spent: %d of %d uses already taken", g.Uses, g.MaxUses)
	}

	if g.MaxUses == 0 {
		return nil
	}
	g.Uses++
	if err := s.save(); err != nil {
		g.Uses--
		return fmt.Errorf("credential could not be charged (grants file not writable): %w", err)
	}
	return nil
}

func (s *Store) MarkTaint(token, host string, now time.Time) error {
	if host == "" {
		return fmt.Errorf("host is required to record taint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	g, ok := s.byTok[token]
	if !ok {
		return fmt.Errorf("no such grant")
	}
	if g.Expired(now) || g.IsTaintSource(host) && g.Tainted {
		return nil
	}
	g.Tainted = true
	g.TaintSources = append(g.TaintSources, host)
	return s.save()
}

func (s *Store) RecordLocalIngress(token string, paths []string, now time.Time) error {
	if len(paths) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	g, ok := s.byTok[token]
	if !ok {
		return fmt.Errorf("no such grant")
	}
	if g.Expired(now) {
		return nil
	}
	before := len(g.LocalIngress) + len(g.InstructionFiles)
	for _, p := range paths {
		g.RecordLocalIngress(p)
	}
	if before == len(g.LocalIngress)+len(g.InstructionFiles) {
		return nil
	}
	return s.save()
}

func (s *Store) RecordToolResult(token, server, tool, digest string, now time.Time) error {
	if server == "" || tool == "" || digest == "" {
		return fmt.Errorf("server, tool and digest are required to record a tool result")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	g, ok := s.byTok[token]
	if !ok {
		return fmt.Errorf("no such grant")
	}
	if g.Expired(now) {
		return nil
	}
	src := "mcp:" + strings.ToLower(server)
	changed := !g.Tainted || !g.IsTaintSource(src)
	g.Tainted = true
	if !g.IsTaintSource(src) {
		g.TaintSources = append(g.TaintSources, src)
	}
	short := digest
	if len(short) > 12 {
		short = short[:12]
	}
	key := fmt.Sprintf("%s/%s#%s", src, strings.ToLower(tool), short)
	if _, exists := g.Artifacts[key]; !exists {
		changed = true
	}
	g.MintArtifact(key, UntrustedRemote, tool, "")
	if !changed {
		return nil
	}
	return s.save()
}

type Store struct {
	mu    sync.Mutex
	path  string
	byTok map[string]*Grant
	mtime time.Time
	size  int64
}

func Open(path string) (*Store, error) {
	s := &Store{path: path, byTok: map[string]*Grant{}}
	if err := s.reloadLocked(true); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) reloadLocked(force bool) error {
	fi, err := os.Stat(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !force && fi.ModTime().Equal(s.mtime) && fi.Size() == s.size {
		return nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var doc struct {
		Grants []*Grant `json:"grants"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {

		return nil
	}
	next := map[string]*Grant{}
	for _, g := range doc.Grants {
		if g != nil && g.Token != "" && g.SessionID != "" {
			next[g.Token] = g
		}
	}
	s.byTok, s.mtime, s.size = next, fi.ModTime(), fi.Size()
	return nil
}

func (s *Store) save() error {
	doc := struct {
		Grants []*Grant `json:"grants"`
	}{}
	for _, g := range s.byTok {
		doc.Grants = append(doc.Grants, g)
	}
	b, err := json.MarshalIndent(doc, "", " ")
	if err != nil {
		return err
	}
	if dir := filepath.Dir(s.path); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	if fi, err := os.Stat(s.path); err == nil {
		s.mtime, s.size = fi.ModTime(), fi.Size()
	}
	return nil
}

func (s *Store) Issue(g *Grant, now time.Time) (*Grant, error) {
	if !KnownBoundaries[g.Boundary] {
		return nil, fmt.Errorf("unknown boundary_kind %q: the issuer only grants sessions that can say where they run",
			g.Boundary)
	}
	if g.SessionID == "" {
		return nil, fmt.Errorf("session_id is required")
	}

	for _, d := range g.Destinations {
		base, _ := splitHostPort(d)
		if why, local := LocalEndpoint(base); local {
			return nil, fmt.Errorf("destination %q is refused: %s. The chokepoint resolves names in its own "+
				"namespace, so this would point at the proxy or the host, not at something the session may reach",
				d, why)
		}
	}
	tok := make([]byte, 32)
	if _, err := rand.Read(tok); err != nil {
		return nil, err
	}
	g.Token = hex.EncodeToString(tok)
	g.IssuedAt = now
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byTok[g.Token] = g
	if err := s.save(); err != nil {
		delete(s.byTok, g.Token)
		return nil, err
	}
	out := *g
	return &out, nil
}

func (s *Store) Attest(token, boundaryID string, addrs []string, now time.Time) (*Grant, error) {
	if boundaryID == "" {
		return nil, fmt.Errorf("boundary_id is required to attest a session")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	g, ok := s.byTok[token]
	if !ok {
		return nil, fmt.Errorf("no such grant")
	}
	if g.Expired(now) {
		return nil, fmt.Errorf("grant expired before attestation")
	}
	g.BoundaryID = boundaryID
	g.BoundaryAddrs = addrs
	g.Attested = true
	g.AttestedAt = now
	if err := s.save(); err != nil {
		g.Attested = false
		return nil, err
	}
	out := *g
	return &out, nil
}

func (s *Store) Lookup(token string) *Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	return s.byTok[token]
}

func (s *Store) Revoke(token string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	if _, ok := s.byTok[token]; !ok {
		return nil
	}
	delete(s.byTok, token)
	return s.save()
}

func (s *Store) Live(now time.Time) []*Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	out := make([]*Grant, 0, len(s.byTok))
	for _, g := range s.byTok {
		if !g.Expired(now) {
			out = append(out, g)
		}
	}
	return out
}

func (s *Store) GrantedEndpoints(now time.Time) map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	out := map[string]bool{}
	for _, g := range s.byTok {
		if g.Expired(now) {
			continue
		}
		for _, d := range g.Destinations {
			if d == "*" || strings.HasPrefix(d, ".") {
				continue
			}
			host, port := splitHostPort(d)
			if host == "" || port == "" {
				continue
			}
			out[net.JoinHostPort(host, port)] = true
		}
	}
	return out
}

func (s *Store) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byTok)
}

func (s *Store) MintArtifacts(token, tool, argsJSON string, now time.Time) error {
	ms := MintFromTurn(tool, argsJSON)
	if len(ms) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_ = s.reloadLocked(false)
	g, ok := s.byTok[token]
	if !ok {
		return fmt.Errorf("no such grant")
	}
	if g.Expired(now) {
		return nil
	}
	for _, m := range ms {
		g.MintArtifact(m.Path, m.Mask, tool, m.Parent)
	}
	if err := s.save(); err != nil {

		return fmt.Errorf("artifact mask not persisted (grants file not writable): %w", err)
	}
	return nil
}

func (s *Store) ArtifactSink(token string, paths []string, body string) (bool, string) {
	g := s.Lookup(token)
	if g == nil {
		return false, ""
	}
	return g.ArtifactSink(paths, body)
}
