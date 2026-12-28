package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/interceptor"
)

func TestEvaluateToolCall_HoldVerdict(t *testing.T) {

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		resp := interceptor.EvaluationResponse{
			Decision:       "HOLD",
			Probability:    0.985,
			ResolvedTier:   "Tier3",
			TotalLatencyMs: 4.5,
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer server.Close()

	cfg := &config.Config{}
	mlClient := interceptor.NewMLClient(server.URL)

	res := EvaluateToolCall(
		"read_file",
		`{"filepath": "sample.txt"}`,
		"req-hold-test-1",
		"test-model",
		"127.0.0.1",
		false,
		time.Now(),
		cfg,
		nil,
		nil,
		mlClient,
		nil,
		nil,
		nil,
	)

	if res.Decision != "HOLD" {
		t.Fatalf("expected decision HOLD, got %s", res.Decision)
	}
	if !res.IsHeld {
		t.Fatalf("expected IsHeld true, got false")
	}
	if res.IsMalicious {
		t.Fatalf("expected IsMalicious false for HOLD, got true")
	}
	if res.HeldTier != "Tier3" {
		t.Fatalf("expected HeldTier Tier3, got %s", res.HeldTier)
	}
}
