package metrics

import (
	"net/http"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

var (
	RequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "semantic_firewall_requests_total",
			Help: "Total number of tool calls evaluated by the semantic firewall.",
		},
		[]string{"tool", "decision", "tier"},
	)

	BlockedTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Name: "semantic_firewall_blocked_total",
			Help: "Total number of malicious tool calls blocked by the firewall.",
		},
		[]string{"tool", "tier"},
	)

	CacheHitsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Name: "semantic_firewall_cache_hits_total",
			Help: "Total number of tool evaluations resolved via the Redis fast-path cache.",
		},
	)

	EvaluationLatency = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Name:    "semantic_firewall_latency_seconds",
			Help:    "End-to-end evaluation latency across multi-tier defense cascade.",
			Buckets: []float64{0.0001, 0.0005, 0.001, 0.002, 0.005, 0.010, 0.025, 0.050, 0.100},
		},
		[]string{"tier", "decision"},
	)
)

func init() {
	prometheus.MustRegister(RequestsTotal)
	prometheus.MustRegister(BlockedTotal)
	prometheus.MustRegister(CacheHitsTotal)
	prometheus.MustRegister(EvaluationLatency)
}

func RecordEvaluation(tool, decision, tier string, latencyMs float64) {
	RequestsTotal.WithLabelValues(tool, decision, tier).Inc()
	if decision == "BLOCK" {
		BlockedTotal.WithLabelValues(tool, tier).Inc()
	}
	if tier == "Cache" {
		CacheHitsTotal.Inc()
	}
	EvaluationLatency.WithLabelValues(tier, decision).Observe(latencyMs / 1000.0)
}

func Handler() http.Handler {
	return promhttp.Handler()
}
