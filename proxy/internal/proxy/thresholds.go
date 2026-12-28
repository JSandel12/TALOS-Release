package proxy

import (
	"os"
	"strings"
	"sync/atomic"
)

var shadowDrifts uint64

func shadowTableEnabled() bool { return os.Getenv("TALOS_SHADOW_TABLE") != "0" }

func ShadowDrifts() uint64 { return atomic.LoadUint64(&shadowDrifts) }

func noteShadowDrift() { atomic.AddUint64(&shadowDrifts, 1) }

func PricedBlock(tool, tier string, probability float64) (blocked bool, priced bool) {
	switch {
	case tier == "" || tier == "Cache" || strings.HasPrefix(tier, "PreFilter"),
		tier == "FailClosed", tier == "SchemaValidator":
		return false, false
	case strings.HasPrefix(tier, "Tier1"):
		return probability >= tier1BlockThreshold, true
	case strings.HasPrefix(tier, "Tier2"):
		return probability >= tier2BlockThreshold, true
	case strings.HasPrefix(tier, "Tier3"):
		threshold, ok := toolTier3Threshold[tool]
		if !ok {
			return false, false
		}
		return probability >= threshold*tier3BarMult, true
	default:
		return false, false
	}
}
