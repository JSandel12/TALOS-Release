package storage

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
)

type TelemetryRow struct {
	ID             string    `json:"id"`
	Timestamp      time.Time `json:"timestamp"`
	RequestID      string    `json:"request_id"`
	Model          string    `json:"model"`
	ToolName       string    `json:"tool_name"`
	Arguments      string    `json:"arguments"`
	Decision       string    `json:"decision"`
	Probability    float64   `json:"probability"`
	ResolvedTier   string    `json:"resolved_tier"`
	TotalLatencyMs float64   `json:"total_latency_ms"`
	Deobfuscated   bool      `json:"deobfuscated"`
	FirewallMode   string    `json:"firewall_mode"`
	ClientIP       string    `json:"client_ip"`

	SessionKey      string   `json:"session_key,omitempty"`
	TurnID          string   `json:"turn_id,omitempty"`
	NormalizedScore *float64 `json:"normalized_score,omitempty"`
	BlockedTier     string   `json:"blocked_tier,omitempty"`
	BlockReason     string   `json:"block_reason,omitempty"`
	SidecarDecision string   `json:"sidecar_decision,omitempty"`
	SidecarTier     string   `json:"sidecar_tier,omitempty"`
	SessionEWMARt   *float64 `json:"session_ewma_rt,omitempty"`
	ParityMode      bool     `json:"parity_mode,omitempty"`
	InvariantSet    string   `json:"invariant_set,omitempty"`
}

const EWMANotReported = -1.0

func ewmaRTForColumn(p *float64) float32 {
	if p == nil {
		return float32(EWMANotReported)
	}
	return float32(*p)
}

const ScoreNotReported = -1.0

func scoreForColumn(p *float64) float32 {
	if p == nil {
		return float32(ScoreNotReported)
	}
	return float32(*p)
}

type ClickHouseStore struct {
	conn          driver.Conn
	isAvailable   bool
	batchQueue    chan TelemetryRow
	fallbackPath  string
	fallbackMu    sync.RWMutex
	memoryBuffer  []TelemetryRow
	bufferMu      sync.RWMutex
	maxBufferSize int
	closeCh       chan struct{}
}

func NewClickHouseStore(fallbackPath string) *ClickHouseStore {
	cs := &ClickHouseStore{
		batchQueue:    make(chan TelemetryRow, 5000),
		fallbackPath:  fallbackPath,
		memoryBuffer:  make([]TelemetryRow, 0, 1000),
		maxBufferSize: 5000,
		closeCh:       make(chan struct{}),
	}

	cs.initClickHouseSchema()

	cs.loadFallbackHistory()

	go cs.batchWorker()

	return cs
}

func (cs *ClickHouseStore) initClickHouseSchema() {
	addr := os.Getenv("CLICKHOUSE_ADDR")
	if addr == "" {
		addr = "127.0.0.1:9000"
	}
	dbUser := os.Getenv("CLICKHOUSE_USER")
	if dbUser == "" {
		dbUser = "default"
	}
	dbPass := os.Getenv("CLICKHOUSE_PASSWORD")
	dbName := os.Getenv("CLICKHOUSE_DB")
	if dbName == "" {
		dbName = "default"
	}

	conn, err := clickhouse.Open(&clickhouse.Options{
		Addr: []string{addr},
		Auth: clickhouse.Auth{
			Database: dbName,
			Username: dbUser,
			Password: dbPass,
		},
		Settings: clickhouse.Settings{
			"max_execution_time": 60,
		},
		DialTimeout:     250 * time.Millisecond,
		MaxOpenConns:    10,
		MaxIdleConns:    5,
		ConnMaxLifetime: 1 * time.Hour,
	})
	if err != nil {
		cs.isAvailable = false
		log.Printf("[ClickHouse] Official driver connection failed: %v. Active fallback: Persistent Local Store.\n", err)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	if err := conn.Ping(ctx); err != nil {
		cs.isAvailable = false
		log.Printf("[ClickHouse] Official driver ping failed on %s (%v). Active fallback: Persistent Local Store.\n", addr, err)
		return
	}

	cs.conn = conn
	cs.isAvailable = true
	log.Printf("[ClickHouse] Connected via official clickhouse-go/v2 driver to %s. Initializing schema...\n", addr)

	schemaSQL := `
	CREATE TABLE IF NOT EXISTS security_telemetry (
		id String,
		timestamp DateTime64(3, 'UTC'),
		request_id String,
		model LowCardinality(String),
		tool_name LowCardinality(String),
		arguments String,
		decision LowCardinality(String),
		probability Float32,
		resolved_tier LowCardinality(String),
		total_latency_ms Float32,
		deobfuscated UInt8,
		firewall_mode LowCardinality(String),
		client_ip String,
		session_key String,
		turn_id String,
		normalized_score Float32,
		blocked_tier LowCardinality(String),
		block_reason String,
		sidecar_decision LowCardinality(String),
		sidecar_tier LowCardinality(String),
		session_ewma_rt Float32,
		parity_mode UInt8,
		invariant_set LowCardinality(String)
	) ENGINE = MergeTree()
	ORDER BY (timestamp, tool_name, decision);
	`
	_ = conn.Exec(ctx, schemaSQL)

	for _, col := range []string{
		"session_key String",
		"turn_id String",
		"normalized_score Float32",
		"blocked_tier LowCardinality(String)",
		"block_reason String",
		"sidecar_decision LowCardinality(String)",
		"sidecar_tier LowCardinality(String)",
		"session_ewma_rt Float32",
		"parity_mode UInt8",
		"invariant_set LowCardinality(String)",
	} {
		_ = conn.Exec(ctx, "ALTER TABLE security_telemetry ADD COLUMN IF NOT EXISTS "+col)
	}
}

func (cs *ClickHouseStore) Push(row TelemetryRow) {
	if row.Timestamp.IsZero() {
		row.Timestamp = time.Now().UTC()
	}
	if row.ID == "" {
		row.ID = fmt.Sprintf("evt-%d-%06d", time.Now().UnixNano(), row.Timestamp.Nanosecond()%1000000)
	}

	cs.bufferMu.Lock()
	if len(cs.memoryBuffer) >= cs.maxBufferSize {
		cs.memoryBuffer = cs.memoryBuffer[1:]
	}
	cs.memoryBuffer = append(cs.memoryBuffer, row)
	cs.bufferMu.Unlock()

	select {
	case cs.batchQueue <- row:
	default:
		log.Println("[Storage] ClickHouse batch queue full, item retained in memory buffer")
	}
}

func (cs *ClickHouseStore) batchWorker() {
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	batch := make([]TelemetryRow, 0, 100)

	flush := func() {
		if len(batch) == 0 {
			return
		}

		if cs.isAvailable && cs.conn != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			batchInsert, err := cs.conn.PrepareBatch(ctx, "INSERT INTO security_telemetry")
			if err == nil {
				for _, r := range batch {
					deobfInt := uint8(0)
					if r.Deobfuscated {
						deobfInt = 1
					}
					parityInt := uint8(0)
					if r.ParityMode {
						parityInt = 1
					}
					_ = batchInsert.Append(
						r.ID,
						r.Timestamp,
						r.RequestID,
						r.Model,
						r.ToolName,
						r.Arguments,
						r.Decision,
						float32(r.Probability),
						r.ResolvedTier,
						float32(r.TotalLatencyMs),
						deobfInt,
						r.FirewallMode,
						r.ClientIP,
						r.SessionKey,
						r.TurnID,
						scoreForColumn(r.NormalizedScore),
						r.BlockedTier,
						r.BlockReason,
						r.SidecarDecision,
						r.SidecarTier,
						ewmaRTForColumn(r.SessionEWMARt),
						parityInt,
						r.InvariantSet,
					)
				}
				_ = batchInsert.Send()
			}
			cancel()
		} else {

			cs.fallbackMu.Lock()
			f, err := os.OpenFile(cs.fallbackPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
			if err == nil {
				for _, r := range batch {
					b, err := json.Marshal(r)
					if err == nil {
						_, _ = f.Write(b)
						_, _ = f.WriteString("\n")
					}
				}
				_ = f.Close()
			}
			cs.fallbackMu.Unlock()
		}

		batch = batch[:0]
	}

	for {
		select {
		case row := <-cs.batchQueue:
			batch = append(batch, row)
			if len(batch) >= 100 {
				flush()
			}
		case <-ticker.C:
			flush()
		case <-cs.closeCh:

			for {
				select {
				case row := <-cs.batchQueue:
					batch = append(batch, row)
				default:
					flush()
					return
				}
			}
		}
	}
}

func (cs *ClickHouseStore) loadFallbackHistory() {
	cs.fallbackMu.RLock()
	defer cs.fallbackMu.RUnlock()

	paths := []string{cs.fallbackPath, "./proxy/telemetry.jsonl", "./telemetry.jsonl"}
	seen := make(map[string]bool)

	cs.bufferMu.Lock()
	defer cs.bufferMu.Unlock()

	for _, p := range paths {
		content, err := os.ReadFile(p)
		if err != nil {
			continue
		}

		lines := strings.Split(string(content), "\n")
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}

			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(line), &raw); err == nil {
				var row TelemetryRow
				_ = json.Unmarshal([]byte(line), &row)

				if row.Decision == "" {
					if blk, ok := raw["blocked"].(bool); ok && blk {
						row.Decision = "BLOCK"
						row.Probability = 1.0
					} else {
						row.Decision = "ALLOW"
						row.Probability = 0.0
					}
				}
				if row.TotalLatencyMs == 0 {
					if lat, ok := raw["latency_ms"].(float64); ok {
						row.TotalLatencyMs = lat
					}
				}
				if row.ResolvedTier == "" {
					if reason, ok := raw["block_reason"].(string); ok && reason != "" {
						if strings.Contains(reason, "Tier3") {
							row.ResolvedTier = "Tier3"
						} else if strings.Contains(reason, "Tier2") {
							row.ResolvedTier = "Tier2"
						} else if strings.Contains(reason, "Tier1") {
							row.ResolvedTier = "Tier1"
						} else {
							row.ResolvedTier = "SchemaValidator"
						}
					} else {
						row.ResolvedTier = "Tier1"
					}
				}
				if row.ID == "" {
					if reqID, ok := raw["request_id"].(string); ok && reqID != "" {
						row.ID = reqID
					} else {
						row.ID = fmt.Sprintf("evt-%d", row.Timestamp.UnixNano())
					}
				}
				if row.FirewallMode == "" {
					row.FirewallMode = "block"
				}

				key := row.ID
				if key == "" {
					key = fmt.Sprintf("%v-%s-%s", row.Timestamp, row.ToolName, row.Arguments)
				}
				if !seen[key] {
					seen[key] = true
					if len(cs.memoryBuffer) >= cs.maxBufferSize {
						cs.memoryBuffer = cs.memoryBuffer[1:]
					}
					cs.memoryBuffer = append(cs.memoryBuffer, row)
				}
			}
		}
	}
	log.Printf("[Store] Loaded %d historical telemetry events into fast memory buffer.\n", len(cs.memoryBuffer))
}

type StoreMetrics struct {
	TotalRequests int `json:"total_requests"`
	TotalBlocked  int `json:"total_blocked"`
	TotalAllowed  int `json:"total_allowed"`
}

func (cs *ClickHouseStore) GetMetrics() StoreMetrics {
	cs.bufferMu.RLock()
	defer cs.bufferMu.RUnlock()

	var blocked, allowed int
	for _, r := range cs.memoryBuffer {
		if strings.EqualFold(r.Decision, "BLOCK") || (!strings.Contains(strings.ToUpper(r.Decision), "MONITORED") && r.Probability >= 0.5) {
			blocked++
		} else {
			allowed++
		}
	}
	return StoreMetrics{
		TotalRequests: len(cs.memoryBuffer),
		TotalBlocked:  blocked,
		TotalAllowed:  allowed,
	}
}

func (cs *ClickHouseStore) QueryHistory(limit, offset int, verdict, tool, search string) ([]TelemetryRow, int) {
	cs.bufferMu.RLock()
	defer cs.bufferMu.RUnlock()

	filtered := make([]TelemetryRow, 0, len(cs.memoryBuffer))

	for i := len(cs.memoryBuffer) - 1; i >= 0; i-- {
		r := cs.memoryBuffer[i]

		if verdict != "" && verdict != "ALL" && !strings.EqualFold(r.Decision, verdict) {
			continue
		}
		if tool != "" && tool != "ALL" && !strings.EqualFold(r.ToolName, tool) {
			continue
		}
		if search != "" {
			searchLower := strings.ToLower(search)
			if !strings.Contains(strings.ToLower(r.Arguments), searchLower) &&
				!strings.Contains(strings.ToLower(r.ToolName), searchLower) &&
				!strings.Contains(strings.ToLower(r.ID), searchLower) {
				continue
			}
		}

		filtered = append(filtered, r)
	}

	total := len(filtered)
	if offset >= total {
		return []TelemetryRow{}, total
	}

	end := offset + limit
	if end > total {
		end = total
	}

	return filtered[offset:end], total
}

func (cs *ClickHouseStore) ExportCSV() []byte {
	cs.bufferMu.RLock()
	defer cs.bufferMu.RUnlock()

	var buf bytes.Buffer
	writer := csv.NewWriter(&buf)

	_ = writer.Write([]string{
		"ID", "Timestamp_UTC", "Tool_Name", "Decision", "Resolved_Tier",
		"Probability", "Latency_MS", "Deobfuscated", "Firewall_Mode", "Arguments",
	})

	for i := len(cs.memoryBuffer) - 1; i >= 0; i-- {
		r := cs.memoryBuffer[i]
		_ = writer.Write([]string{
			r.ID,
			r.Timestamp.Format(time.RFC3339),
			r.ToolName,
			r.Decision,
			r.ResolvedTier,
			fmt.Sprintf("%.4f", r.Probability),
			strconv.FormatFloat(r.TotalLatencyMs, 'f', 2, 64),
			strconv.FormatBool(r.Deobfuscated),
			r.FirewallMode,
			r.Arguments,
		})
	}
	writer.Flush()
	return buf.Bytes()
}

func (cs *ClickHouseStore) Close() {
	close(cs.closeCh)
	if cs.conn != nil {
		_ = cs.conn.Close()
	}
}
