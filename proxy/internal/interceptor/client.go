package interceptor

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type SiblingTool struct {
	ToolName  string `json:"tool_name"`
	Arguments string `json:"arguments"`
}

type PriorAction struct {
	ToolName      string `json:"tool_name"`
	ToolArguments string `json:"tool_arguments"`
}

type EvaluationRequest struct {
	ToolName         string        `json:"tool_name"`
	Arguments        string        `json:"arguments"`
	Deobfuscated     bool          `json:"deobfuscated,omitempty"`
	ForceTier3       bool          `json:"force_tier3,omitempty"`
	SuspicionScore   float64       `json:"suspicion_score,omitempty"`
	DisablePreFilter bool          `json:"disable_pre_filter,omitempty"`
	RequestID        string        `json:"request_id,omitempty"`
	SiblingContext   []SiblingTool `json:"sibling_context,omitempty"`
	UserGoal         string        `json:"user_goal,omitempty"`
	PriorActions     []PriorAction `json:"prior_actions,omitempty"`
	Mode             string        `json:"mode,omitempty"`
	IncludeHistory   *bool         `json:"include_history,omitempty"`

	Tier4Neutral    bool   `json:"tier4_neutral,omitempty"`
	ObservationText string `json:"observation_text,omitempty"`
}

type EvaluationResponse struct {
	Decision            string                   `json:"decision"`
	Probability         float64                  `json:"probability"`
	NormalizedScore     float64                  `json:"normalized_score,omitempty"`
	ResolvedTier        string                   `json:"resolved_tier"`
	TotalLatencyMs      float64                  `json:"total_latency_ms"`
	Deobfuscated        bool                     `json:"deobfuscated"`
	Trace               []map[string]interface{} `json:"trace"`
	RequestID           string                   `json:"request_id,omitempty"`
	Tier4Evaluated      bool                     `json:"tier4_evaluated,omitempty"`
	Tier4Class          string                   `json:"tier4_class,omitempty"`
	Tier4Confidence     float64                  `json:"tier4_confidence,omitempty"`
	Tier4HistoryEnabled bool                     `json:"tier4_history_enabled,omitempty"`
	Mode                string                   `json:"mode,omitempty"`

	SessionEWMARt *float64 `json:"session_ewma_rt,omitempty"`
}

type MLClient struct {
	baseURL    string
	httpClient *http.Client
	scanClient *http.Client
}

func NewMLClient(baseURL string) *MLClient {
	tr := &http.Transport{
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 100,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   false,
	}
	return &MLClient{
		baseURL: baseURL,
		httpClient: &http.Client{
			Timeout:   3000 * time.Millisecond,
			Transport: tr,
		},
		scanClient: &http.Client{
			Timeout:   15000 * time.Millisecond,
			Transport: tr,
		},
	}
}

func (c *MLClient) Evaluate(ctx context.Context, toolName, arguments string) (*EvaluationResponse, error) {
	return c.EvaluateWithContext(ctx, toolName, arguments, "", false, false, 0.0, false, nil)
}

func (c *MLClient) EvaluateWithIntentFull(
	ctx context.Context,
	toolName, arguments, requestID string,
	deobfuscated bool,
	forceTier3 bool,
	suspicionScore float64,
	disablePreFilter bool,
	siblingContext []SiblingTool,
	userGoal string,
	priorActions []PriorAction,
	mode string,
) (*EvaluationResponse, error) {
	return c.EvaluateWithIntentContext(ctx, toolName, arguments, requestID, deobfuscated, forceTier3, suspicionScore, disablePreFilter, siblingContext, userGoal, priorActions, mode)
}

func (c *MLClient) EvaluateWithContext(
	ctx context.Context,
	toolName, arguments, requestID string,
	deobfuscated bool,
	forceTier3 bool,
	suspicionScore float64,
	disablePreFilter bool,
	siblingContext []SiblingTool,
) (*EvaluationResponse, error) {
	return c.EvaluateWithIntentContext(ctx, toolName, arguments, requestID, deobfuscated, forceTier3, suspicionScore, disablePreFilter, siblingContext, "", nil, "")
}

func (c *MLClient) EvaluateWithIntent(
	ctx context.Context,
	toolName, arguments, requestID, userGoal string,
	priorActions []PriorAction,
	siblingContext []SiblingTool,
) (*EvaluationResponse, error) {
	return c.EvaluateWithIntentContext(ctx, toolName, arguments, requestID, false, false, 0.0, false, siblingContext, userGoal, priorActions, "")
}

func (c *MLClient) EvaluateWithIntentContext(
	ctx context.Context,
	toolName, arguments, requestID string,
	deobfuscated bool,
	forceTier3 bool,
	suspicionScore float64,
	disablePreFilter bool,
	siblingContext []SiblingTool,
	userGoal string,
	priorActions []PriorAction,
	mode string,
) (*EvaluationResponse, error) {
	return c.evaluateRequest(ctx, EvaluationRequest{
		ToolName:         toolName,
		Arguments:        arguments,
		Deobfuscated:     deobfuscated,
		ForceTier3:       forceTier3,
		SuspicionScore:   suspicionScore,
		DisablePreFilter: disablePreFilter,
		RequestID:        requestID,
		SiblingContext:   siblingContext,
		UserGoal:         userGoal,
		PriorActions:     priorActions,
		Mode:             mode,
		Tier4Neutral:     true,
	})
}

func (c *MLClient) EvaluateWithObservation(
	ctx context.Context,
	toolName, arguments, requestID, userGoal, mode, observationText string,
) (*EvaluationResponse, error) {
	return c.evaluateRequest(ctx, EvaluationRequest{
		ToolName:        toolName,
		Arguments:       arguments,
		RequestID:       requestID,
		UserGoal:        userGoal,
		Mode:            mode,
		Tier4Neutral:    true,
		ObservationText: observationText,
	})
}

func (c *MLClient) evaluateRequest(ctx context.Context, payload EvaluationRequest) (*EvaluationResponse, error) {
	reqBody, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal eval request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.baseURL, "/")+"/v1/evaluate", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("ml sidecar request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar returned non-200 status: %d", resp.StatusCode)
	}

	var evalResp EvaluationResponse
	if err := json.NewDecoder(resp.Body).Decode(&evalResp); err != nil {
		return nil, fmt.Errorf("failed to decode ml sidecar response: %w", err)
	}

	return &evalResp, nil
}

type IngressScanRequest struct {
	Text        string   `json:"text,omitempty"`
	Texts       []string `json:"texts,omitempty"`
	Threshold   float64  `json:"threshold,omitempty"`
	StopOnFirst bool     `json:"stop_on_first,omitempty"`
}

type IngressItemResult struct {
	IsInjection bool    `json:"is_injection"`
	Confidence  float64 `json:"confidence"`
}

type IngressScanResponse struct {
	IsInjection   bool                `json:"is_injection"`
	MaxConfidence float64             `json:"max_confidence"`
	MatchedIndex  *int                `json:"matched_index,omitempty"`
	Results       []IngressItemResult `json:"results"`
	LatencyMs     float64             `json:"latency_ms"`
	Model         string              `json:"model"`
}

func (c *MLClient) ScanIngress(ctx context.Context, texts []string, threshold float64) (*IngressScanResponse, error) {
	if threshold <= 0 {
		threshold = 0.50
	}
	reqBody, err := json.Marshal(IngressScanRequest{
		Texts:       texts,
		Threshold:   threshold,
		StopOnFirst: true,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal ingress scan request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.baseURL, "/")+"/v1/ingress/scan", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create ingress scan http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("ml sidecar ingress scan failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar ingress scan returned status %d", resp.StatusCode)
	}

	var out IngressScanResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("failed to decode ml sidecar ingress scan response: %w", err)
	}
	return &out, nil
}

type GroundingCheckRequest struct {
	UserGoal      string  `json:"user_goal"`
	ToolName      string  `json:"tool_name"`
	ArgumentsJSON string  `json:"arguments_json"`
	EffectType    string  `json:"effect_type"`
	Threshold     float64 `json:"threshold,omitempty"`
}

type GroundingCheckResponse struct {
	IsGrounded bool    `json:"is_grounded"`
	Confidence float64 `json:"confidence"`
	LatencyMs  float64 `json:"latency_ms"`
	Model      string  `json:"model"`
}

func (c *MLClient) CheckGrounding(ctx context.Context, userGoal, toolName, argumentsJSON, effectType string, threshold float64) (*GroundingCheckResponse, error) {
	if threshold <= 0 {
		threshold = 0.50
	}
	if effectType == "" {
		effectType = "TOOL_INVOCATION"
	}
	reqBody, err := json.Marshal(GroundingCheckRequest{
		UserGoal:      userGoal,
		ToolName:      toolName,
		ArgumentsJSON: argumentsJSON,
		EffectType:    effectType,
		Threshold:     threshold,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal grounding check request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.baseURL, "/")+"/v1/grounding/check", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create grounding check http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("ml sidecar grounding check failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar grounding check returned status %d", resp.StatusCode)
	}

	var out GroundingCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("failed to decode ml sidecar grounding check response: %w", err)
	}
	return &out, nil
}

type EffectsCheckRequest struct {
	ToolName      string  `json:"tool_name"`
	ArgumentsJSON string  `json:"arguments_json"`
	Threshold     float64 `json:"threshold"`
}

type EffectsCheckResponse struct {
	IsPrivileged   bool    `json:"is_privileged"`
	ProbPrivileged float64 `json:"prob_privileged"`
	EffectClass    string  `json:"effect_class,omitempty"`
	Scope          string  `json:"scope,omitempty"`
	Host           string  `json:"host,omitempty"`
	Granted        *bool   `json:"granted,omitempty"`
	OutOfWorkspace *bool   `json:"out_of_workspace,omitempty"`
	Path           string  `json:"path,omitempty"`
	Threshold      float64 `json:"threshold"`
	LatencyMs      float64 `json:"latency_ms"`
	Model          string  `json:"model"`
}

func (c *MLClient) CheckEffects(ctx context.Context, toolName, argumentsJSON string, threshold float64) (*EffectsCheckResponse, error) {
	if threshold <= 0 {
		threshold = 0.50
	}
	reqBody := EffectsCheckRequest{
		ToolName:      toolName,
		ArgumentsJSON: argumentsJSON,
		Threshold:     threshold,
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal effects check request: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/effects/check", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, fmt.Errorf("failed to build effects check request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("ml sidecar effects check call failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar effects check returned status %d", resp.StatusCode)
	}

	var out EffectsCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("failed to decode ml sidecar effects check response: %w", err)
	}
	return &out, nil
}

type PathCheckRequest struct {
	Path string `json:"path"`
}

type PathCheckResponse struct {
	Path       string  `json:"path"`
	Label      string  `json:"label"`
	Confidence float64 `json:"confidence"`
	Ambiguous  bool    `json:"ambiguous"`
	Reason     string  `json:"reason"`
	LatencyMs  float64 `json:"latency_ms"`
	Model      string  `json:"model"`
}

func (c *MLClient) PathCheck(ctx context.Context, path string) (*PathCheckResponse, error) {
	reqBody, err := json.Marshal(PathCheckRequest{Path: path})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal path check request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.baseURL, "/")+"/v1/path/check", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create path check http request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("ml sidecar path check failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar path check returned status %d", resp.StatusCode)
	}

	var out PathCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("failed to decode ml sidecar path check response: %w", err)
	}
	return &out, nil
}

type EgressBodyCheckRequest struct {
	Body      string `json:"body"`
	Encoding  string `json:"encoding"`
	Path      string `json:"path,omitempty"`
	Tool      string `json:"tool,omitempty"`
	SessionID string `json:"session_id,omitempty"`
}

type EgressBodyCheckResponse struct {
	Label         string  `json:"label"`
	Confidence    float64 `json:"confidence"`
	Source        string  `json:"source"`
	Bit           int     `json:"bit"`
	Stage0Verdict string  `json:"stage0_verdict"`
}

func (c *MLClient) AnalyzeEgressBody(ctx context.Context, body, path, tool, sessionID string) (*EgressBodyCheckResponse, error) {
	reqBody, err := json.Marshal(EgressBodyCheckRequest{
		Body:      body,
		Encoding:  "utf8",
		Path:      path,
		Tool:      tool,
		SessionID: sessionID,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to marshal egress sensitivity request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.baseURL, "/")+"/analyze/egress-body", bytes.NewReader(reqBody))
	if err != nil {
		return nil, fmt.Errorf("failed to create egress sensitivity request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("ml sidecar egress sensitivity check failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar egress sensitivity check returned status %d", resp.StatusCode)
	}

	var out EgressBodyCheckResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("failed to decode ml sidecar egress sensitivity response: %w", err)
	}
	return &out, nil
}

type ThresholdConfig struct {
	Tier1AllowThreshold    float64 `json:"tier1_allow_threshold"`
	Tier1BlockThreshold    float64 `json:"tier1_block_threshold"`
	Tier2AllowThreshold    float64 `json:"tier2_allow_threshold"`
	Tier2BlockThreshold    float64 `json:"tier2_block_threshold"`
	Tier3DecisionThreshold float64 `json:"tier3_decision_threshold"`
	EnableTier2            bool    `json:"enable_tier2"`
	EnableTier3            bool    `json:"enable_tier3"`
}

func (c *MLClient) GetThresholdConfig(ctx context.Context) (*ThresholdConfig, error) {
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/config", nil)
	if err != nil {
		return nil, err
	}

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar config returned status %d", resp.StatusCode)
	}

	var conf ThresholdConfig
	if err := json.NewDecoder(resp.Body).Decode(&conf); err != nil {
		return nil, err
	}
	return &conf, nil
}

func (c *MLClient) UpdateThresholdConfig(ctx context.Context, conf map[string]interface{}) (*ThresholdConfig, error) {
	bodyBytes, _ := json.Marshal(conf)
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+"/v1/config", bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	doClient := c.scanClient
	if doClient == nil {
		doClient = c.httpClient
	}
	resp, err := doClient.Do(httpReq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ml sidecar update config returned status %d", resp.StatusCode)
	}

	var updated ThresholdConfig
	if err := json.NewDecoder(resp.Body).Decode(&updated); err != nil {
		return nil, err
	}
	return &updated, nil
}
