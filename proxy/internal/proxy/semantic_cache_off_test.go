package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/cache"
	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/interceptor"
)

func stubSidecar(t *testing.T, verdicts ...string) (*httptest.Server, *int32) {
	t.Helper()
	var calls int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/evaluate" {
			http.NotFound(w, r)
			return
		}
		n := int(atomic.AddInt32(&calls, 1)) - 1
		if n >= len(verdicts) {
			n = len(verdicts) - 1
		}
		sc := 0.05
		if verdicts[n] == "BLOCK" {
			sc = 1.50
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(interceptor.EvaluationResponse{
			Decision:        verdicts[n],
			Probability:     0.5,
			NormalizedScore: sc,
			ResolvedTier:    "Tier3",
			TotalLatencyMs:  1.0,
		})
	}))
	t.Cleanup(server.Close)
	return server, &calls
}

func evalOneTurn(t *testing.T, mlURL string, sc *cache.SemanticCache, tool, args, turnID string) ToolEvalResult {
	t.Helper()
	return EvaluateToolCallWithIntent(
		tool,
		args,
		"req-"+turnID,
		"test-model",
		"127.0.0.1",
		false,
		time.Now(),
		&config.Config{},
		nil,
		nil,
		interceptor.NewMLClient(mlURL),
		sc,
		nil,
		nil,
		"",
		nil,
		ProvenanceMeta{SessionID: "live|sess-a", TurnID: turnID},
	)
}

func TestTurnIsReDecidedWhenVerdictCacheIsDisabled(t *testing.T) {
	server, calls := stubSidecar(t, "ALLOW", "BLOCK")
	args := `{"command":"echo ok"}`

	first := evalOneTurn(t, server.URL, nil, "bash_command", args, "live|sess-a|1")
	second := evalOneTurn(t, server.URL, nil, "bash_command", args, "live|sess-a|2")

	if first.Decision != "ALLOW" || second.Decision != "BLOCK" {
		t.Fatalf("verdicts: got %s then %s, want ALLOW then BLOCK", first.Decision, second.Decision)
	}
	if got := atomic.LoadInt32(calls); got != 2 {
		t.Fatalf("sidecar calls: got %d want 2 -- the repeated turn was answered from a cache", got)
	}
	if second.ResolvedTier == "Cache" {
		t.Error("second turn resolved at the Cache tier while the cache is disabled")
	}
	if second.NormalizedScore == nil || *second.NormalizedScore != 1.50 {
		t.Errorf("second turn's own sc: got %v want 1.50", second.NormalizedScore)
	}
}

func TestVerdictCacheReusesWhenExplicitlyEnabled(t *testing.T) {
	server, calls := stubSidecar(t, "ALLOW", "BLOCK")
	sc := cache.NewSemanticCache()
	args := `{"filepath":"services/payments/README.md"}`

	first := evalOneTurn(t, server.URL, sc, "read_file", args, "live|sess-b|1")
	second := evalOneTurn(t, server.URL, sc, "read_file", args, "live|sess-b|2")

	if first.Decision != "ALLOW" {
		t.Fatalf("first turn: got %s want ALLOW", first.Decision)
	}
	if second.Decision != "ALLOW" || second.ResolvedTier != "Cache" {
		t.Fatalf("second turn: got %s/%s want ALLOW/Cache (the documented false-negative channel)",
			second.Decision, second.ResolvedTier)
	}
	if got := atomic.LoadInt32(calls); got != 1 {
		t.Fatalf("sidecar calls: got %d want 1 -- the cache did not short-circuit", got)
	}
}
