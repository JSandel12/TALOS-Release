package proxy

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gin-gonic/gin"

	"semantic-firewall-proxy/internal/config"
	"semantic-firewall-proxy/internal/interceptor"
	"semantic-firewall-proxy/internal/models"
	"semantic-firewall-proxy/internal/telemetry"
)

func readFirstTelemetryRow(t *testing.T, path string) models.TelemetryRecord {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("open telemetry: %v", err)
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		var rec models.TelemetryRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("bad telemetry row %q: %v", line, err)
		}
		return rec
	}
	t.Fatal("telemetry file has no rows")
	return models.TelemetryRecord{}
}

func TestEvaluateToolCallExposesAttribution(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(interceptor.EvaluationResponse{
			Decision:        "ALLOW",
			Probability:     0.031,
			NormalizedScore: 0.91,
			ResolvedTier:    "Tier3",
			TotalLatencyMs:  6.25,
		})
	}))
	defer server.Close()

	logPath := filepath.Join(t.TempDir(), "telemetry.jsonl")
	logger, err := telemetry.NewAsyncLogger(logPath, 8)
	if err != nil {
		t.Fatalf("async logger: %v", err)
	}

	cfg := &config.Config{}
	mlClient := interceptor.NewMLClient(server.URL)
	pmeta := ProvenanceMeta{
		TenantID: "t1", AgentID: "agent-a", DomainID: "d1", MissionID: "m1",
		SessionID: "live9|sess-3", TurnID: "live9|sess-3|12", IdentitySource: "headers",
	}

	res := EvaluateToolCallWithIntent(
		"read_file",
		`{"filepath":"services/payments/README.md"}`,
		"live9|sess-3",
		"test-model",
		"127.0.0.1",
		false,
		time.Now(),
		cfg,
		nil,
		logger,
		mlClient,
		nil,
		nil,
		nil,
		"",
		nil,
		pmeta,
	)
	if err := logger.Close(); err != nil {
		t.Fatalf("close logger: %v", err)
	}

	if res.Decision != "ALLOW" {
		t.Fatalf("stub sidecar returned ALLOW, got %s", res.Decision)
	}
	if res.NormalizedScore == nil || *res.NormalizedScore != 0.91 {
		t.Errorf("sc: got %v want 0.91", res.NormalizedScore)
	}
	if res.SidecarDecision != "ALLOW" || res.SidecarTier != "Tier3" {
		t.Errorf("sidecar view: got %q/%q want ALLOW/Tier3", res.SidecarDecision, res.SidecarTier)
	}
	if res.SessionEWMARt == nil || *res.SessionEWMARt != 0.0 {
		t.Errorf("session EWMA (Go policy): got %v want 0.0", res.SessionEWMARt)
	}
	if res.SessionKey != "live9|sess-3" {
		t.Errorf("session key: got %q want live9|sess-3", res.SessionKey)
	}
	if res.ParityMode {
		t.Error("parity mode must remain false under unified Go policy")
	}
	if res.InvariantSet != "default" {
		t.Errorf("invariant set: got %q want default (the shipped default)", res.InvariantSet)
	}

	row := readFirstTelemetryRow(t, logPath)
	if row.TurnID != "live9|sess-3|12" || row.SessionKey != "live9|sess-3" {
		t.Errorf("join keys missing from the row: turn_id=%q session_key=%q",
			row.TurnID, row.SessionKey)
	}
	if row.NormalizedScore == nil || *row.NormalizedScore != 0.91 || row.ResolvedTier != "Tier3" {
		t.Errorf("row attribution: sc=%v tier=%q", row.NormalizedScore, row.ResolvedTier)
	}
	if row.SessionEWMARt == nil || *row.SessionEWMARt != 0.0 {
		t.Errorf("row EWMA: %v", row.SessionEWMARt)
	}
	if row.ParityMode {
		t.Error("row parity flag must be false under unified Go policy")
	}
	if row.InvariantSet != "default" {
		t.Errorf("row invariant set: got %q want default", row.InvariantSet)
	}
}

func TestProvenanceMetaCarriesTurnID(t *testing.T) {
	gin.SetMode(gin.TestMode)
	c, _ := gin.CreateTestContext(httptest.NewRecorder())
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	req.Header.Set("X-Turn-Id", "  live9|sess-3|12  ")
	req.Header.Set("X-Session-ID", "live9|sess-3")
	c.Request = req

	meta := ProvenanceMetaFromRequest(c)
	if meta.TurnID != "live9|sess-3|12" {
		t.Fatalf("turn id: got %q want live9|sess-3|12 (trimmed)", meta.TurnID)
	}
	if meta.IdentitySource != "headers" {
		t.Errorf("identity source: got %q", meta.IdentitySource)
	}

	c2, _ := gin.CreateTestContext(httptest.NewRecorder())
	c2.Request = httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	if got := ProvenanceMetaFromRequest(c2).TurnID; got != "" {
		t.Errorf("turn id without the header: got %q want empty", got)
	}
}
