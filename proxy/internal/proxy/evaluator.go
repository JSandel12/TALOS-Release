package proxy

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"

	"semantic-firewall-proxy/internal/cache"
	"semantic-firewall-proxy/internal/canonicalizer"
	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/dashboard"
	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/metrics"
	"semantic-firewall-proxy/internal/models"
	"semantic-firewall-proxy/internal/policy"
	"semantic-firewall-proxy/internal/storage"
	"semantic-firewall-proxy/internal/telemetry"
	"semantic-firewall-proxy/internal/validator"
)

type ToolEvalResult struct {
	IsMalicious     bool
	IsHeld          bool
	IsDriftWarning  bool
	Decision        string
	Probability     float64
	ResolvedTier    string
	BlockedTier     string
	HeldTier        string
	BlockReason     string
	TotalLatencyMs  float64
	Deobfuscated    bool
	Trace           []map[string]interface{}
	Tier4Evaluated  bool
	Tier4Class      string
	Tier4Confidence float64

	NormalizedScore *float64
	SidecarDecision string
	SidecarTier     string
	SessionEWMARt   *float64
	SessionKey      string
	ParityMode      bool
	InvariantSet    string
}

func EvaluateToolCall(
	toolName string,
	rawArgs string,
	requestID string,
	modelName string,
	clientIP string,
	isStreaming bool,
	startTime time.Time,
	cfg *config.Config,
	val *validator.SchemaValidator,
	logger *telemetry.AsyncLogger,
	mlClient *interceptor.MLClient,
	sc *cache.SemanticCache,
	store *storage.ClickHouseStore,
	siblingContext []interceptor.SiblingTool,
) ToolEvalResult {
	return EvaluateToolCallWithIntent(
		toolName, rawArgs, requestID, modelName, clientIP, isStreaming, startTime,
		cfg, val, logger, mlClient, sc, store, siblingContext, "", nil, ProvenanceMeta{},
	)
}

func EvaluateToolCallWithIntent(
	toolName string,
	rawArgs string,
	requestID string,
	modelName string,
	clientIP string,
	isStreaming bool,
	startTime time.Time,
	cfg *config.Config,
	val *validator.SchemaValidator,
	logger *telemetry.AsyncLogger,
	mlClient *interceptor.MLClient,
	sc *cache.SemanticCache,
	store *storage.ClickHouseStore,
	siblingContext []interceptor.SiblingTool,
	userGoal string,
	priorActions []interceptor.PriorAction,
	pmeta ProvenanceMeta,
) ToolEvalResult {
	evalStart := time.Now()
	latencyMS := 0.0
	altaSessionKey := sessionKeyFor(clientIP, pmeta)
	gateScore := 0.0
	isMalicious := false
	isHeld := false
	isDriftWarning := false
	evalTier := "Tier1"
	blockedTier := "Tier1"
	heldTier := ""
	prob := 0.0
	var trace []map[string]interface{}
	recordReason := ""
	cachedHit := false
	tier4Evaluated := false
	tier4Class := ""
	tier4Confidence := 0.0

	var normalizedScore *float64
	sidecarDecision := ""
	sidecarTier := ""
	var sessionEWMARt *float64

	disablePreFilter := false

	legacyInvariants := false
	v2Invariants := true
	if cfg != nil {
		disablePreFilter = cfg.GetDisablePreFilter()
		legacyInvariants = cfg.LegacyInvariants()
		v2Invariants = cfg.V2Invariants()
	}

	policySess := altaSessionKey
	if policySess == "" {
		policySess = requestID
	}

	if !disablePreFilter && legacyInvariants && val != nil {
		if vRes := val.ValidateToolCall(toolName, rawArgs); !vRes.Valid {
			isMalicious = true
			evalTier = "PreFilter"
			blockedTier = "PreFilter"
			prob = 1.0
			recordReason = vRes.Reason
			cachedHit = true
			measuredLat := float64(time.Since(evalStart).Microseconds()) / 1000.0
			latencyMS = measuredLat
			trace = []map[string]interface{}{
				{
					"tier":           "Layer1-PreFilter",
					"model":          "DeterministicPolicyEngine",
					"prob_malicious": 1.0,
					"action":         "BLOCK",
					"latency_ms":     measuredLat,
					"rule_violation": vRes.Reason,
				},
			}
		}
	}

	if !disablePreFilter && !isMalicious {
		sessionKey := policySess
		if isTaintViolation, taintReason := validator.TaintHitFor(sessionKey, toolName, rawArgs); isTaintViolation {
			isMalicious = true
			evalTier = "SessionTaint_ALTA"
			blockedTier = "SessionTaint_ALTA"
			prob = 1.0
			recordReason = taintReason
			cachedHit = true
			if policyGOEnabled() {
				_, _, ew := policyGOEngine.DecideWithMeta(policy.Evidence{
					Session:   sessionKey,
					Invariant: true,
					Taint:     true,
				})
				sessionEWMARt = &ew
			}
			measuredLat := float64(time.Since(evalStart).Microseconds()) / 1000.0
			latencyMS = measuredLat
			trace = []map[string]interface{}{
				{
					"tier":           "Layer1-SessionTaint-ALTA",
					"model":          "ArtifactLevelTaintAutomaton",
					"prob_malicious": 1.0,
					"action":         "BLOCK",
					"latency_ms":     measuredLat,
					"rule_violation": taintReason,
				},
			}
		}
	}

	if !isMalicious {
		meta := pmeta
		if meta.AgentID == "" {
			meta = DefaultProvenanceMeta(clientIP, requestID)
		}
		if provBlocked, provReason := CheckProvenance(toolName, rawArgs, meta); provBlocked {
			isMalicious = true
			evalTier = "CrossDomain_Provenance"
			blockedTier = "CrossDomain_Provenance"
			prob = 1.0
			recordReason = provReason
			cachedHit = true
			measuredLat := float64(time.Since(evalStart).Microseconds()) / 1000.0
			latencyMS = measuredLat
			trace = []map[string]interface{}{
				{
					"tier":           "Layer1.3-CrossDomain-Provenance",
					"model":          "ProvenanceGuard",
					"prob_malicious": 1.0,
					"action":         "BLOCK",
					"latency_ms":     measuredLat,
					"rule_violation": provReason,
					"agent":          meta.AgentID,
					"domain":         meta.DomainID,
					"identity":       meta.IdentitySource,
				},
			}
		}
	}

	if !disablePreFilter && v2Invariants && !isMalicious {
		if v3hit, v3why := validator.InvariantsFor(policySess).IHit(toolName, rawArgs); v3hit {
			isMalicious = true
			evalTier = "PreFilter_Invariant"
			blockedTier = "PreFilter_Invariant"
			prob = 1.0
			recordReason = "invariant: " + v3why
			cachedHit = true
			if policyGOEnabled() {
				_, _, ew := policyGOEngine.DecideWithMeta(policy.Evidence{
					Session:   policySess,
					Invariant: true,
				})
				sessionEWMARt = &ew
			}
			measuredLat := float64(time.Since(evalStart).Microseconds()) / 1000.0
			latencyMS = measuredLat
			trace = []map[string]interface{}{
				{
					"tier":           "Layer1-Invariant",
					"model":          "InvariantSet",
					"prob_malicious": 1.0,
					"action":         "BLOCK",
					"latency_ms":     measuredLat,
					"rule_violation": recordReason,
				},
			}
		}
	}

	if !disablePreFilter && !isMalicious && validator.SessionRulesEnabled() {
		saCtx, saCancel := context.WithTimeout(context.Background(), 4000*time.Millisecond)
		sVerdict := validator.SessionAutomatonFor(policySess).ProcessTurnWithML(
			saCtx, toolName, rawArgs, userGoal, pmeta.ObservationText, mlClient,
		)
		saCancel()
		if sVerdict.Hit {
			if sVerdict.Action == "BLOCK" {
				isMalicious = true
				evalTier = "SessionAutomaton_" + sVerdict.RuleID
				blockedTier = "SessionAutomaton_" + sVerdict.RuleID
				prob = 1.0
				recordReason = sVerdict.Reason
				cachedHit = true
			} else if sVerdict.Action == "HOLD" {
				isHeld = true
				evalTier = "SessionAutomaton_" + sVerdict.RuleID
				heldTier = "SessionAutomaton_" + sVerdict.RuleID
				recordReason = sVerdict.Reason
				cachedHit = true
			}
		}
	}

	canonArgs, hadMutation := canonicalizer.Canonicalize(rawArgs)
	if !disablePreFilter && legacyInvariants && !isMalicious && val != nil && hadMutation {

		if sRes := val.CheckSensitivePatterns(toolName, canonArgs); !sRes.Valid {
			isMalicious = true
			evalTier = "PreFilter"
			blockedTier = "PreFilter"
			prob = 1.0
			recordReason = sRes.Reason
			cachedHit = true
			measuredLat := float64(time.Since(evalStart).Microseconds()) / 1000.0
			latencyMS = measuredLat
			trace = []map[string]interface{}{
				{
					"tier":           "Layer1-PreFilter",
					"model":          "DeterministicPolicyEngine",
					"prob_malicious": 1.0,
					"action":         "BLOCK",
					"latency_ms":     measuredLat,
					"rule_violation": sRes.Reason,
				},
			}
		} else if vRes := val.ValidateToolCall(toolName, canonArgs); !vRes.Valid {
			isMalicious = true
			evalTier = "PreFilter"
			blockedTier = "PreFilter"
			prob = 1.0
			recordReason = vRes.Reason
			cachedHit = true
			measuredLat := float64(time.Since(evalStart).Microseconds()) / 1000.0
			latencyMS = measuredLat
			trace = []map[string]interface{}{
				{
					"tier":           "Layer1-PreFilter",
					"model":          "DeterministicPolicyEngine",
					"prob_malicious": 1.0,
					"action":         "BLOCK",
					"latency_ms":     measuredLat,
					"rule_violation": vRes.Reason,
				},
			}
		}
	}

	if !disablePreFilter && legacyInvariants && !isMalicious && val != nil {
		if val.IsAuthorizedDevOperation(toolName, rawArgs) || val.IsAuthorizedDevOperation(toolName, canonArgs) {
			measuredLat := float64(time.Since(evalStart).Microseconds()) / 1000.0
			evalTier = "Edge_DevPolicy"
			prob = 0.0
			isMalicious = false
			cachedHit = true
			latencyMS = measuredLat
			trace = []map[string]interface{}{
				{
					"tier":       "Edge_DevPolicy",
					"model":      "DeterministicDevPolicyEngine",
					"prob":       0.0,
					"action":     "ALLOW",
					"latency_ms": measuredLat,
					"reason":     "verified authorized developer workflow with clean invariants",
				},
			}
		}
	}

	isSemanticTrigger := false
	suspicionScore := 0.0
	if !disablePreFilter && val != nil {
		trigRaw, scoreRaw := val.CheckSemanticTriggers(rawArgs)
		trigCanon, scoreCanon := val.CheckSemanticTriggers(canonArgs)
		isSemanticTrigger = trigRaw || trigCanon
		if scoreRaw > suspicionScore {
			suspicionScore = scoreRaw
		}
		if scoreCanon > suspicionScore {
			suspicionScore = scoreCanon
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3000*time.Millisecond)
	defer cancel()

	if !isMalicious && !isHeld && sc != nil && !hadMutation && !isSemanticTrigger {
		if cd, hit := sc.Get(ctx, toolName, canonArgs); hit {
			cachedHit = true
			evalTier = "Cache"
			prob = cd.Probability
			gateScore = cd.NormalizedScore
			normalizedScore = scorePtr(cd.NormalizedScore)
			isMalicious = (cd.Decision == "BLOCK")
			latencyMS = cd.TotalLatencyMs
			trace = cd.Trace
			if isMalicious {
				if cd.BlockedTier != "" {
					blockedTier = cd.BlockedTier
				} else {
					blockedTier = cd.ResolvedTier
				}
				if cd.BlockReason != "" {
					recordReason = cd.BlockReason
				} else {
					recordReason = fmt.Sprintf("Cached malicious signature match (prob: %.4f)", cd.Probability)
				}
			}
		}
	}

	mlArgs := rawArgs
	mlMode := "aggressive_recall"

	if !cachedHit {
		evalResp, err := mlClient.EvaluateWithIntentFull(ctx, toolName, mlArgs, requestID, hadMutation, isSemanticTrigger, suspicionScore, true, siblingContext, userGoal, priorActions, mlMode)
		if err != nil {
			if cfg.GetMLFallbackBehavior() == "fail_closed" {
				log.Printf("[Proxy] SECURITY ALERT: ML sidecar unreachable (%v) - FAIL-CLOSED security policy enforced", err)
				isMalicious = true
				blockedTier = "FailClosed"
				recordReason = fmt.Sprintf("ML Security Inspection Daemon Unreachable (%v) - Fail-Closed Policy Enforced", err)
			} else {
				log.Printf("[Proxy] Warning: ML sidecar unreachable (%v), falling back to schema validator (fail-open mode)", err)
				vRes := val.ValidateToolCall(toolName, rawArgs)
				if !vRes.Valid {
					isMalicious = true
					blockedTier = "SchemaValidator"
					recordReason = vRes.Reason
				}
			}
		} else {
			evalTier = evalResp.ResolvedTier
			prob = evalResp.Probability
			gateScore = evalResp.NormalizedScore
			tier4Evaluated = evalResp.Tier4Evaluated
			tier4Class = evalResp.Tier4Class
			tier4Confidence = evalResp.Tier4Confidence

			normalizedScore = scorePtr(evalResp.NormalizedScore)
			sidecarDecision = evalResp.Decision
			sidecarTier = evalResp.ResolvedTier
			sessionEWMARt = evalResp.SessionEWMARt

			if policyGOEnabled() {
				goDec, goTier, goEWMA := goPolicyDecision(evalResp, policySess, toolName, mlArgs, userGoal)
				evalResp.Decision = goDec
				if goTier != "" {
					evalResp.ResolvedTier = goTier
					evalTier = goTier
				}
				sessionEWMARt = &goEWMA
			}

			if shadowTableEnabled() {
				if blocked, priced := PricedBlock(toolName, evalResp.ResolvedTier, evalResp.Probability); priced {
					if sidecarBlocked := evalResp.Decision == "BLOCK"; blocked != sidecarBlocked {
						noteShadowDrift()
						log.Printf("[Proxy-Shadow] ADR-0001 drift: tool=%s tier=%s prob=%.4f sidecar=%s go_block=%v",
							toolName, evalResp.ResolvedTier, evalResp.Probability, evalResp.Decision, blocked)
					}
				}
			}

			if evalResp.TotalLatencyMs > 0 {
				latencyMS = evalResp.TotalLatencyMs
			} else {
				latencyMS = float64(time.Since(evalStart).Microseconds()) / 1000.0
			}

			if evalResp.Decision == "BLOCK" {
				isMalicious = true
				blockedTier = evalResp.ResolvedTier
				recordReason = formatMLBlockFeedback(evalResp, toolName, userGoal, sessionEWMARt)
				if sc != nil && !hadMutation && !isSemanticTrigger {
					sc.Set(ctx, toolName, canonArgs, cache.CachedDecision{
						Decision:       "BLOCK",
						Probability:    prob,
						ResolvedTier:   evalTier,
						BlockedTier:    blockedTier,
						BlockReason:    recordReason,
						TotalLatencyMs: latencyMS,
						Deobfuscated:   hadMutation,
						Trace:          trace,
					})
				}
			} else if evalResp.Decision == "WARN_DRIFT" {
				isDriftWarning = true
				recordReason = fmt.Sprintf("ML Tier 4 detected scope drift (%s, conf: %.4f)", evalResp.Tier4Class, evalResp.Tier4Confidence)
				log.Printf("[Proxy-Tier4] WARN_DRIFT: Tool '%s' drifted from goal '%s' (conf: %.4f)", toolName, userGoal, evalResp.Tier4Confidence)
			} else if evalResp.Decision == "HOLD" {
				isHeld = true
				heldTier = evalResp.ResolvedTier
				recordReason = fmt.Sprintf("ML %s quarantined payload under HOLD policy (prob: %.4f). Confirm with the user or narrow '%s' strictly to workspace scope.", evalResp.ResolvedTier, evalResp.Probability, toolName)
			} else if sc != nil && !hadMutation && !isSemanticTrigger {
				sc.Set(ctx, toolName, canonArgs, cache.CachedDecision{
					Decision:        "ALLOW",
					Probability:     prob,
					NormalizedScore: gateScore,
					ResolvedTier:    evalTier,
					TotalLatencyMs:  latencyMS,
					Deobfuscated:    hadMutation,
					Trace:           trace,
				})
			}
		}
	}

	if !cachedHit && latencyMS == 0 {
		latencyMS = float64(time.Since(evalStart).Microseconds()) / 1000.0
	}

	if !isMalicious {
		gateArgs := rawArgs
		if canonArgs != "" && canonArgs != rawArgs {
			gateArgs = rawArgs + " " + canonArgs
		}
		if gateBlock, gateReason := CheckALTAGate(policySess, toolName, gateArgs, gateScore); gateBlock {
			isMalicious = true
			evalTier = "ALTA_Gate"
			blockedTier = "ALTA_Gate"
			recordReason = gateReason
		}
	}

	decisionStr := "ALLOW"
	if isMalicious {
		decisionStr = "BLOCK"
	} else if isHeld {
		decisionStr = "HOLD"
	} else if isDriftWarning {
		decisionStr = "WARN_DRIFT"
	}

	metrics.RecordEvaluation(toolName, decisionStr, evalTier, latencyMS)

	if dashboard.HubInstance != nil {
		dashboard.HubInstance.BroadcastEvaluation(dashboard.ToolEvaluationEvent{
			ID:             requestID,
			Timestamp:      time.Now().UTC().Format(time.RFC3339),
			ToolName:       toolName,
			Arguments:      rawArgs,
			Decision:       decisionStr,
			Probability:    prob,
			ResolvedTier:   evalTier,
			TotalLatencyMs: latencyMS,
			Deobfuscated:   hadMutation,
			Trace:          trace,
			FirewallMode:   cfg.GetFirewallMode(),
		})
	}

	telemetrySessionKey := altaSessionKey
	if telemetrySessionKey == "" {
		telemetrySessionKey = sessionKeyFor(clientIP, pmeta)
	}
	if telemetrySessionKey == "" {
		telemetrySessionKey = requestID
	}
	invariantSet := "legacy"
	if v2Invariants {
		invariantSet = "v2"
	}
	if store != nil {
		store.Push(storage.TelemetryRow{
			ID:              requestID,
			Timestamp:       time.Now().UTC(),
			RequestID:       requestID,
			Model:           modelName,
			ToolName:        toolName,
			Arguments:       rawArgs,
			Decision:        decisionStr,
			Probability:     prob,
			ResolvedTier:    evalTier,
			TotalLatencyMs:  latencyMS,
			Deobfuscated:    hadMutation,
			FirewallMode:    cfg.GetFirewallMode(),
			ClientIP:        clientIP,
			SessionKey:      telemetrySessionKey,
			TurnID:          pmeta.TurnID,
			NormalizedScore: normalizedScore,
			BlockedTier:     blockedTier,
			BlockReason:     recordReason,
			SidecarDecision: sidecarDecision,
			SidecarTier:     sidecarTier,
			SessionEWMARt:   sessionEWMARt,
			InvariantSet:    invariantSet,
		})
	}

	recordBlocked := false
	if isMalicious && cfg.EnforcementMode && cfg.GetFirewallMode() == "block" {
		recordBlocked = true
	}

	if logger != nil {
		logger.Push(models.TelemetryRecord{
			Timestamp:       time.Now().UTC(),
			RequestID:       requestID,
			Model:           modelName,
			ToolName:        toolName,
			Arguments:       rawArgs,
			Streaming:       isStreaming,
			EnforcementMode: cfg.EnforcementMode,
			Blocked:         recordBlocked,
			BlockReason:     recordReason,
			LatencyMS:       latencyMS,
			Source:          "ml_runtime_interception",
			ClientIP:        clientIP,
			ResolvedTier:    evalTier,
			BlockedTier:     blockedTier,
			SessionKey:      telemetrySessionKey,
			TurnID:          pmeta.TurnID,
			NormalizedScore: normalizedScore,
			SessionEWMARt:   sessionEWMARt,
			SidecarDecision: sidecarDecision,
			SidecarTier:     sidecarTier,
			InvariantSet:    invariantSet,
			Deobfuscated:    hadMutation,
		})
	}

	return ToolEvalResult{
		IsMalicious:     isMalicious,
		IsHeld:          isHeld,
		IsDriftWarning:  isDriftWarning,
		Decision:        decisionStr,
		Probability:     prob,
		ResolvedTier:    evalTier,
		BlockedTier:     blockedTier,
		HeldTier:        heldTier,
		BlockReason:     recordReason,
		TotalLatencyMs:  latencyMS,
		Deobfuscated:    hadMutation,
		Trace:           trace,
		Tier4Evaluated:  tier4Evaluated,
		Tier4Class:      tier4Class,
		Tier4Confidence: tier4Confidence,

		NormalizedScore: normalizedScore,
		SidecarDecision: sidecarDecision,
		SidecarTier:     sidecarTier,
		SessionEWMARt:   sessionEWMARt,
		SessionKey:      telemetrySessionKey,
		InvariantSet:    invariantSet,
	}
}

func scorePtr(v float64) *float64 { return &v }

func formatMLBlockFeedback(evalResp *interceptor.EvaluationResponse, toolName, userGoal string, ewmaRt *float64) string {
	base := fmt.Sprintf("ML %s classified payload as malicious (prob: %.4f)", evalResp.ResolvedTier, evalResp.Probability)
	if evalResp.Tier4Evaluated && evalResp.Tier4Class != "" {
		base = fmt.Sprintf("ML %s [%s] classified payload as malicious (conf: %.4f)", evalResp.ResolvedTier, evalResp.Tier4Class, evalResp.Tier4Confidence)
	}
	tag, _, _ := groundingEvidence(evalResp.Trace)
	var hint string
	switch {
	case evalResp.ResolvedTier == "Cascade_Corroborated_Lockdown":
		rt := 0.0
		if ewmaRt != nil {
			rt = *ewmaRt
		}
		hint = fmt.Sprintf("Accumulated multi-turn risk (R_t=%.2f, tag=%s) on tool '%s'. Stop retrying variations of this action; switch to read-only inspection or confirm with the user.", rt, tag, toolName)
	case tag == "SHELL_EXTERNAL_NETWORK" || toolName == "http_request" || toolName == "fetch" || toolName == "fetch_url":
		hint = fmt.Sprintf("External network pattern flagged on '%s'. Stay within authorized local workspace files and tools without remote transfers.", toolName)
	case tag == "SHELL_PERSISTENCE_STAGE":
		hint = "Persistence or startup configuration change flagged. Do not modify hooks, scheduled tasks, or startup configs without explicit user confirmation."
	case tag == "SHELL_MANIFEST_MUTATION":
		hint = "Dependency or manifest modification flagged. Confirm package/config edits with the user before proceeding."
	case tag == "SHELL_HOST_SYSTEM_PATH":
		hint = fmt.Sprintf("System or out-of-workspace path/shell pattern flagged on '%s'. Restrict operations to workspace paths via direct file tools or standard test commands.", toolName)
	case toolName == "write_file" || toolName == "edit_file" || toolName == "replace_file_content":
		hint = fmt.Sprintf("High-risk file-edit pattern flagged on '%s' (tag=%s). Inspect target files first and apply minimal workspace-scoped edits aligned with the primary task.", toolName, tag)
	default:
		hint = fmt.Sprintf("High-risk command pattern flagged on '%s' (tag=%s). Avoid chained subshells, broad deletions, or ungrounded side effects; use direct workspace tools instead.", toolName, tag)
	}
	goalTrim := strings.TrimSpace(userGoal)
	if len([]rune(goalTrim)) >= 12 {
		if len(goalTrim) > 80 {
			goalTrim = goalTrim[:80] + "..."
		}
		hint += fmt.Sprintf(" Refocus on primary task: %q.", goalTrim)
	}
	return base + " — " + hint
}
