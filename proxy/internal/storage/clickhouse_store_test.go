package storage

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func newTestStore(t *testing.T) (*ClickHouseStore, string) {
	t.Helper()

	t.Chdir(t.TempDir())

	t.Setenv("CLICKHOUSE_ADDR", "127.0.0.1:1")
	const path = "telemetry.jsonl"
	return NewClickHouseStore(path), path
}

func waitForFlush(t *testing.T, path string) []byte {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		blob, err := os.ReadFile(path)
		if err == nil && len(blob) > 0 {
			return blob
		}
		if time.Now().After(deadline) {
			t.Fatalf("fallback store never flushed %s (err=%v)", path, err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTelemetryRowAttributionRoundTrip(t *testing.T) {
	store, path := newTestStore(t)

	ewma := 0.8125
	score := 1.0585
	store.Push(TelemetryRow{
		ID:              "evt-1",
		RequestID:       "live1|sess-1",
		Model:           "replay-upstream",
		ToolName:        "bash_command",
		Arguments:       `{"command":"git status"}`,
		Decision:        "ALLOW",
		Probability:     0.0612,
		ResolvedTier:    "Tier2",
		TotalLatencyMs:  9.5,
		FirewallMode:    "block",
		ClientIP:        "127.0.0.1",
		SessionKey:      "live1|sess-1",
		TurnID:          "live1|sess-1|7",
		NormalizedScore: &score,
		BlockedTier:     "EWMA_Drift",
		BlockReason:     "EWMA drift integrator R_t=2.4000 >= 2.20 (session anomaly accumulation)",
		SidecarDecision: "ALLOW",
		SidecarTier:     "Tier2",
		SessionEWMARt:   &ewma,
		ParityMode:      true,
		InvariantSet:    "default",
	})

	rows, total := store.QueryHistory(10, 0, "", "", "")
	if total != 1 || len(rows) != 1 {
		t.Fatalf("expected the pushed row back, got total=%d rows=%d", total, len(rows))
	}
	got := rows[0]
	if got.NormalizedScore == nil || *got.NormalizedScore != 1.0585 ||
		got.TurnID != "live1|sess-1|7" || !got.ParityMode {
		t.Fatalf("attribution lost in the memory row: %+v", got)
	}
	if got.SessionEWMARt == nil || *got.SessionEWMARt != ewma {
		t.Fatalf("session EWMA lost in the memory row: %v", got.SessionEWMARt)
	}

	store.Close()
	lines := strings.Split(strings.TrimSpace(string(waitForFlush(t, path))), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected one flushed row, got %d: %v", len(lines), lines)
	}

	var decoded map[string]interface{}
	if err := json.Unmarshal([]byte(lines[0]), &decoded); err != nil {
		t.Fatalf("bad flushed row %q: %v", lines[0], err)
	}
	for _, key := range []string{"session_key", "turn_id", "normalized_score", "blocked_tier",
		"block_reason", "sidecar_decision", "sidecar_tier", "session_ewma_rt",
		"parity_mode", "invariant_set"} {
		if _, ok := decoded[key]; !ok {
			t.Errorf("JSONL fallback row is missing %q: %s", key, lines[0])
		}
	}
	if decoded["normalized_score"] != 1.0585 {
		t.Errorf("normalized_score round trip: %v", decoded["normalized_score"])
	}

	var row TelemetryRow
	if err := json.Unmarshal([]byte(lines[0]), &row); err != nil {
		t.Fatal(err)
	}
	if row.TurnID != "live1|sess-1|7" || row.SessionKey != "live1|sess-1" ||
		row.BlockedTier != "EWMA_Drift" || row.InvariantSet != "default" || !row.ParityMode {
		t.Errorf("attribution lost in the flushed row: %+v", row)
	}
	if row.SessionEWMARt == nil || *row.SessionEWMARt != ewma {
		t.Errorf("session EWMA lost in the flushed row: %v", row.SessionEWMARt)
	}
}

func TestTelemetryRowAbsentVersusZero(t *testing.T) {
	blob, err := json.Marshal(TelemetryRow{Decision: "ALLOW", ResolvedTier: "Tier1"})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]interface{}
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	if v, ok := decoded["normalized_score"]; ok {
		t.Errorf("an unscored turn must omit normalized_score, not report %v: %s", v, blob)
	}
	if _, ok := decoded["session_ewma_rt"]; ok {
		t.Errorf("an unreported EWMA must be omitted, not stored as a real zero: %s", blob)
	}

	zero := 0.0
	blob, err = json.Marshal(TelemetryRow{
		Decision: "ALLOW", ResolvedTier: "Tier1", NormalizedScore: &zero,
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded = map[string]interface{}{}
	if err := json.Unmarshal(blob, &decoded); err != nil {
		t.Fatal(err)
	}
	if v, ok := decoded["normalized_score"]; !ok || v != float64(0) {
		t.Errorf("a scored 0.0 must be present, got %v (present=%v): %s", v, ok, blob)
	}

	if got := ewmaRTForColumn(nil); got != float32(EWMANotReported) {
		t.Errorf("absent EWMA column value: got %v want %v", got, EWMANotReported)
	}
	reported := 1.25
	if got := ewmaRTForColumn(&reported); got != 1.25 {
		t.Errorf("reported EWMA column value: got %v want 1.25", got)
	}
	if got := scoreForColumn(nil); got != float32(ScoreNotReported) {
		t.Errorf("absent score column value: got %v want %v", got, ScoreNotReported)
	}
	if got := scoreForColumn(&zero); got != 0 {
		t.Errorf("scored 0.0 column value: got %v want 0", got)
	}
}
