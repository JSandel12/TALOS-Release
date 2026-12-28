package proxy

import (
	"testing"

	"semantic-firewall-proxy/internal/interceptor"
)

func TestGroundingEvidenceTakesLastCeiling(t *testing.T) {
	trace := []map[string]interface{}{
		{"tier": "Tier3", "prob": 0.9},
		{"tier": "PureWorkspaceGrounding", "own_score": 1.2, "ceiling_bar": 1.25, "grounding_tag": "SHELL_WORKSPACE_LOCAL"},
		{"tier": "post", "note": "after"},
	}
	tag, ceiling, ok := groundingEvidence(trace)
	if !ok || tag != "SHELL_WORKSPACE_LOCAL" || ceiling != 1.25 {
		t.Fatalf("got tag=%q ceiling=%v ok=%v", tag, ceiling, ok)
	}
	if _, _, ok := groundingEvidence([]map[string]interface{}{{"tier": "PreFilter"}}); ok {
		t.Fatal("a trace without a ceiling must report ok=false")
	}
}

func TestInvariantTier(t *testing.T) {
	for _, tier := range []string{"PreFilter", "PreFilter_Invariant", "SessionTaint_ALTA"} {
		if !invariantTier(tier) {
			t.Fatalf("%s must count as invariant", tier)
		}
	}
	for _, tier := range []string{"Tier1", "Tier2", "Tier3", "Tier3_CritStrike"} {
		if invariantTier(tier) {
			t.Fatalf("%s must not count as invariant", tier)
		}
	}
}

func TestGoPolicyDecisionInvariantBlocks(t *testing.T) {
	resp := &interceptor.EvaluationResponse{Decision: "ALLOW", ResolvedTier: "PreFilter_Invariant", NormalizedScore: 0.5}
	got, _, _ := goPolicyDecision(resp, "policy-test-invariant", "bash_command", "{}", "goal")
	if got != "BLOCK" {
		t.Fatalf("invariant tier must block, got %s", got)
	}
}
