package provenance

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

type Policy struct {
	allowed map[string]struct{}
	ingress map[string]struct{}
	egress  map[string]struct{}

	DenyAllCrossDomain bool
}

func NewPolicy() *Policy { return &Policy{allowed: make(map[string]struct{})} }

func edgeKey(from, to string) string { return from + "\x00" + to }

func put(m *map[string]struct{}, from, to string) {
	if *m == nil {
		*m = make(map[string]struct{})
	}
	(*m)[edgeKey(from, to)] = struct{}{}
}

func has(m map[string]struct{}, from, to string) bool {
	_, ok := m[edgeKey(from, to)]
	return ok
}

func (p *Policy) Allow(from, to string) *Policy {
	put(&p.allowed, from, to)
	return p
}

func (p *Policy) AllowIngress(from, to string) *Policy {
	put(&p.ingress, from, to)
	return p
}

func (p *Policy) AllowEgress(from, to string) *Policy {
	put(&p.egress, from, to)
	return p
}

func (p *Policy) Allows(from, to string) bool {
	return p.AllowsIngress(from, to) || p.AllowsEgress(from, to)
}

func (p *Policy) AllowsIngress(from, to string) bool {
	if p == nil || from == "" || to == "" {
		return false
	}
	return has(p.allowed, from, to) || has(p.ingress, from, to)
}

func (p *Policy) AllowsEgress(from, to string) bool {
	if p == nil || from == "" || to == "" {
		return false
	}
	return has(p.allowed, from, to) || has(p.egress, from, to)
}

func (p *Policy) Edges() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.allowed)+len(p.ingress)+len(p.egress))
	for k := range p.allowed {
		out = append(out, strings.Replace(k, "\x00", " <-> ", 1))
	}
	for k := range p.ingress {
		out = append(out, strings.Replace(k, "\x00", " ->(in) ", 1))
	}
	for k := range p.egress {
		out = append(out, strings.Replace(k, "\x00", " (out)-> ", 1))
	}
	sort.Strings(out)
	return out
}

func RootDomain(tenantID, missionID, rootAgent string) string {
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		s = strings.ReplaceAll(s, "/", "_")
		s = strings.ReplaceAll(s, "\\", "_")
		return s
	}
	return fmt.Sprintf("dom:%s/%s/%s", clean(tenantID), clean(missionID), clean(rootAgent))
}

var ErrSpawnInvalid = errors.New("provenance: invalid spawn token")

type SpawnClaims struct {
	TenantID     string   `json:"tenant_id"`
	ParentAgent  string   `json:"parent_agent"`
	ChildAgent   string   `json:"child_agent"`
	DomainID     string   `json:"domain_id"`
	MissionID    string   `json:"mission_id"`
	AllowedTools []string `json:"allowed_tools,omitempty"`
	IssuedAt     int64    `json:"issued_at"`
	ExpiresAt    int64    `json:"expires_at"`
}

func SignSpawn(key []byte, c SpawnClaims) (string, error) {
	if err := ValidateKey(key); err != nil {
		return "", err
	}
	if c.TenantID == "" || c.ParentAgent == "" || c.ChildAgent == "" || c.DomainID == "" {
		return "", fmt.Errorf("%w: missing identity fields", ErrSpawnInvalid)
	}
	now := time.Now().UTC()
	if c.IssuedAt == 0 {
		c.IssuedAt = now.Unix()
	}
	if c.ExpiresAt == 0 {
		c.ExpiresAt = now.Add(12 * time.Hour).Unix()
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	sig := mac.Sum(nil)
	return base64.RawURLEncoding.EncodeToString(payload) + "." +
		base64.RawURLEncoding.EncodeToString(sig), nil
}

func VerifySpawn(key []byte, token string, now time.Time) (SpawnClaims, error) {
	var out SpawnClaims
	if err := ValidateKey(key); err != nil {
		return out, err
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		return out, fmt.Errorf("%w: malformed", ErrSpawnInvalid)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return out, fmt.Errorf("%w: payload encoding", ErrSpawnInvalid)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return out, fmt.Errorf("%w: signature encoding", ErrSpawnInvalid)
	}
	mac := hmac.New(sha256.New, key)
	mac.Write(payload)
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return out, fmt.Errorf("%w: signature", ErrSpawnInvalid)
	}
	if err := json.Unmarshal(payload, &out); err != nil {
		return out, fmt.Errorf("%w: payload", ErrSpawnInvalid)
	}
	if out.ExpiresAt != 0 && now.Unix() > out.ExpiresAt {
		return out, fmt.Errorf("%w: expired", ErrSpawnInvalid)
	}
	if out.TenantID == "" || out.ParentAgent == "" || out.ChildAgent == "" || out.DomainID == "" {
		return out, fmt.Errorf("%w: incomplete claims", ErrSpawnInvalid)
	}
	return out, nil
}

func CapabilitySubset(parent, child []string) bool {
	if len(child) == 0 {
		return true
	}
	have := make(map[string]struct{}, len(parent))
	for _, t := range parent {
		have[t] = struct{}{}
	}
	for _, t := range child {
		if _, ok := have[t]; !ok {
			return false
		}
	}
	return true
}
