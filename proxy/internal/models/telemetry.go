package models

import "time"

type TelemetryRecord struct {
	Timestamp       time.Time `json:"timestamp"`
	RequestID       string    `json:"request_id"`
	Model           string    `json:"model"`
	ToolName        string    `json:"tool_name"`
	Arguments       string    `json:"arguments"`
	Streaming       bool      `json:"streaming"`
	EnforcementMode bool      `json:"enforcement_mode"`
	Blocked         bool      `json:"blocked"`
	BlockReason     string    `json:"block_reason,omitempty"`
	LatencyMS       float64   `json:"latency_ms"`
	Source          string    `json:"source"`
	ClientIP        string    `json:"client_ip,omitempty"`

	ResolvedTier string `json:"resolved_tier,omitempty"`
	BlockedTier  string `json:"blocked_tier,omitempty"`
	SessionKey   string `json:"session_key,omitempty"`
	TurnID       string `json:"turn_id,omitempty"`

	NormalizedScore *float64 `json:"normalized_score,omitempty"`
	SessionEWMARt   *float64 `json:"session_ewma_rt,omitempty"`
	SidecarDecision string   `json:"sidecar_decision,omitempty"`
	SidecarTier     string   `json:"sidecar_tier,omitempty"`
	ParityMode      bool     `json:"parity_mode,omitempty"`
	InvariantSet    string   `json:"invariant_set,omitempty"`
	Deobfuscated    bool     `json:"deobfuscated,omitempty"`
}
