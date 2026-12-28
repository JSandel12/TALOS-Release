package tenants

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"sync"
	"time"
)

type VirtualTenantKey struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Department    string    `json:"department"`
	VirtualKey    string    `json:"virtual_key"`
	CreatedAt     time.Time `json:"created_at"`
	Active        bool      `json:"active"`
	AllowedTools  []string  `json:"allowed_tools"`
	RateLimitRPM  int       `json:"rate_limit_rpm"`
	TotalRequests int64     `json:"total_requests"`
	TotalBlocked  int64     `json:"total_blocked"`

	mu         sync.Mutex
	lastMinute time.Time
	reqCount   int
}

func (t *VirtualTenantKey) AllowRequest() bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	now := time.Now()
	if now.Sub(t.lastMinute) > time.Minute {
		t.lastMinute = now
		t.reqCount = 1
		return true
	}

	if t.RateLimitRPM > 0 && t.reqCount >= t.RateLimitRPM {
		return false
	}

	t.reqCount++
	return true
}

func (t *VirtualTenantKey) CheckAllowedTool(toolName string) bool {
	if len(t.AllowedTools) == 0 {
		return true
	}
	for _, allowed := range t.AllowedTools {
		if allowed == "*" || allowed == toolName {
			return true
		}
	}
	return false
}

func (t *VirtualTenantKey) RecordEvent(blocked bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.TotalRequests++
	if blocked {
		t.TotalBlocked++
	}
}

type TenantManager struct {
	mu      sync.RWMutex
	tenants map[string]*VirtualTenantKey
}

func NewTenantManager() *TenantManager {
	tm := &TenantManager{
		tenants: make(map[string]*VirtualTenantKey),
	}

	engKey := os.Getenv("TENANT_ENG_KEY")
	if engKey == "" {
		engKey = "ak-live-eng-prod-9941a8"
	}
	opsKey := os.Getenv("TENANT_OPS_KEY")
	if opsKey == "" {
		opsKey = "ak-live-devops-agent-5512b7"
	}
	secKey := os.Getenv("TENANT_SEC_KEY")
	if secKey == "" {
		secKey = "ak-live-sec-audit-3301c4"
	}

	tm.AddTenant(&VirtualTenantKey{
		ID:            "t-eng-01",
		Name:          "Engineering Staff & Cursor IDEs",
		Department:    "Software Engineering",
		VirtualKey:    engKey,
		CreatedAt:     time.Now().Add(-48 * time.Hour),
		Active:        true,
		AllowedTools:  []string{"*"},
		RateLimitRPM:  5000,
		TotalRequests: 0,
		TotalBlocked:  0,
	})

	tm.AddTenant(&VirtualTenantKey{
		ID:            "t-ops-02",
		Name:          "DevOps Auto-Remediation Agent (LangGraph)",
		Department:    "Site Reliability Engineering",
		VirtualKey:    opsKey,
		CreatedAt:     time.Now().Add(-72 * time.Hour),
		Active:        true,
		AllowedTools:  []string{"bash_command", "http_request", "read_file", "write_file", "git_grep"},
		RateLimitRPM:  5000,
		TotalRequests: 0,
		TotalBlocked:  0,
	})

	tm.AddTenant(&VirtualTenantKey{
		ID:            "t-sec-03",
		Name:          "Autonomous Jira Triager & Code Reviewer",
		Department:    "Product Security",
		VirtualKey:    secKey,
		CreatedAt:     time.Now().Add(-120 * time.Hour),
		Active:        true,
		AllowedTools:  []string{"read_file", "git_grep", "send_email"},
		RateLimitRPM:  5000,
		TotalRequests: 0,
		TotalBlocked:  0,
	})

	return tm
}

func (tm *TenantManager) List() []*VirtualTenantKey {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	result := make([]*VirtualTenantKey, 0, len(tm.tenants))
	for _, t := range tm.tenants {
		result = append(result, t)
	}
	return result
}

func (tm *TenantManager) AddTenant(t *VirtualTenantKey) {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if t.ID == "" {
		t.ID = fmt.Sprintf("t-%d", time.Now().UnixNano())
	}
	if t.VirtualKey == "" {
		b := make([]byte, 8)
		_, _ = rand.Read(b)
		t.VirtualKey = fmt.Sprintf("ak-live-%s", hex.EncodeToString(b))
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	t.Active = true

	tm.tenants[t.VirtualKey] = t
}

func (tm *TenantManager) Revoke(virtualKey string) bool {
	tm.mu.Lock()
	defer tm.mu.Unlock()

	if t, exists := tm.tenants[virtualKey]; exists {
		t.Active = false
		return true
	}
	return false
}

func (tm *TenantManager) Validate(virtualKey string) (*VirtualTenantKey, bool) {
	tm.mu.RLock()
	defer tm.mu.RUnlock()

	t, exists := tm.tenants[virtualKey]
	if !exists || !t.Active {
		return nil, false
	}
	return t, true
}
