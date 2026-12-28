package provenance

import "time"

type ArtifactRecord struct {
	ContentID   string    `json:"content_id"`
	TenantID    string    `json:"tenant_id"`
	Taint       TaintSet  `json:"taint"`
	DomainID    string    `json:"domain_id"`
	OriginAgent string    `json:"origin_agent"`
	SpawnPath   []string  `json:"spawn_path,omitempty"`
	Lineage     string    `json:"lineage,omitempty"`
	Medium      string    `json:"medium,omitempty"`
	Size        int64     `json:"size,omitempty"`
	Identity    string    `json:"identity"`
	FirstSeen   time.Time `json:"first_seen"`
}

type TransferEdge struct {
	TenantID   string    `json:"tenant_id"`
	FromDomain string    `json:"from_domain"`
	ToDomain   string    `json:"to_domain"`
	ContentID  string    `json:"content_id"`
	Taint      TaintSet  `json:"taint"`
	Medium     string    `json:"medium"`
	At         time.Time `json:"at"`
	Allowed    bool      `json:"allowed"`
	Reason     string    `json:"reason,omitempty"`
}

type AgentContext struct {
	TenantID  string
	AgentID   string
	DomainID  string
	MissionID string
	SpawnPath []string
}

type Decision struct {
	Allowed bool
	Code    string
	Reason  string
	Record  *ArtifactRecord
	Edge    *TransferEdge
}

const (
	CodeAllow             = "allow"
	CodeIntraDomain       = "intra_domain"
	CodeAllowedEdge       = "allowed_edge"
	CodeForbiddenTransfer = "forbidden_transfer"
	CodeEgressBlocked     = "egress_blocked"
	CodeEgressAllowed     = "egress_allowed"
	CodeUntainted         = "untainted"
)
