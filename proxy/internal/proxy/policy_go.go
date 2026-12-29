package proxy

import (
	"os"
	"strings"

	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/policy"
	"semantic-firewall-proxy/internal/validator"
)

var policyGOEngine = policy.New(policy.DefaultConfig())

func policyGOEnabled() bool { return os.Getenv("TALOS_POLICY_GO") != "0" }

func groundingEvidence(trace []map[string]interface{}) (tag string, ceiling float64, ok bool) {
	for i := len(trace) - 1; i >= 0; i-- {
		entry := trace[i]
		if entry == nil {
			continue
		}
		if raw, present := entry["ceiling_bar"]; present {
			if v, isNum := raw.(float64); isNum {
				ceiling = v
				tag, _ = entry["grounding_tag"].(string)
				if tag == "" {
					tag = "DEFAULT"
				}
				return tag, ceiling, true
			}
		}
	}
	return "DEFAULT", 0, false
}

func invariantTier(resolved string) bool {
	return strings.Contains(resolved, "Invariant") ||
		strings.Contains(resolved, "PreFilter") ||
		strings.Contains(resolved, "Taint")
}

func goPolicyDecision(evalResp *interceptor.EvaluationResponse, session, tool, args, goal string) (string, string, float64) {
	if session == "" {
		session = "default_session"
	}
	tag, ceiling, _ := groundingEvidence(evalResp.Trace)
	dec, pTier, ewma := policyGOEngine.DecideWithMeta(policy.Evidence{
		Session:    session,
		Tool:       tool,
		Args:       args,
		Goal:       goal,
		Tag:        tag,
		SC:         evalResp.NormalizedScore,
		CeilingBar: ceiling,
		Invariant:  invariantTier(evalResp.ResolvedTier),
		Taint:      strings.Contains(evalResp.ResolvedTier, "Taint") || validator.HasSecretTaintFor(session),
	})
	if dec == "ALLOW" && evalResp.Decision == "HOLD" {
		return "HOLD", evalResp.ResolvedTier, ewma
	}
	if pTier != "" {
		return dec, pTier, ewma
	}
	return dec, evalResp.ResolvedTier, ewma
}
