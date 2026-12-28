package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

type CachedDecision struct {
	Decision        string                   `json:"decision"`
	Probability     float64                  `json:"probability"`
	NormalizedScore float64                  `json:"normalized_score,omitempty"`
	ResolvedTier    string                   `json:"resolved_tier"`
	BlockedTier     string                   `json:"blocked_tier,omitempty"`
	BlockReason     string                   `json:"block_reason,omitempty"`
	TotalLatencyMs  float64                  `json:"total_latency_ms"`
	Deobfuscated    bool                     `json:"deobfuscated"`
	Trace           []map[string]interface{} `json:"trace"`
	CachedAt        time.Time                `json:"cached_at"`
}

type memoryEntry struct {
	data      CachedDecision
	expiresAt time.Time
}

type SemanticCache struct {
	rdb         *redis.Client
	isRedisUp   bool
	memCache    sync.Map
	defaultTTL  time.Duration
	keyPrefix   string
	statsHits   uint64
	statsMisses uint64
	statsMu     sync.RWMutex
}

func NewSemanticCache() *SemanticCache {
	redisAddr := os.Getenv("REDIS_URL")
	if redisAddr == "" {
		redisAddr = "localhost:6379"
	}

	sc := &SemanticCache{
		defaultTTL: 1 * time.Hour,
		keyPrefix:  "asf:cache:",
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:         redisAddr,
		Password:     os.Getenv("REDIS_PASSWORD"),
		DB:           0,
		DialTimeout:  200 * time.Millisecond,
		ReadTimeout:  100 * time.Millisecond,
		WriteTimeout: 100 * time.Millisecond,
		PoolSize:     50,
		MinIdleConns: 0,
		MaxRetries:   0,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()

	if err := rdb.Ping(ctx).Err(); err == nil {
		sc.rdb = rdb
		sc.isRedisUp = true
		log.Printf("[Cache] Connected to Redis at %s (TTL: %v)\n", redisAddr, sc.defaultTTL)
	} else {
		log.Printf("[Cache] Redis not available at %s (%v). Active fallback: In-Memory Fast Cache.\n", redisAddr, err)
		sc.isRedisUp = false
		_ = rdb.Close()
	}

	go sc.cleanupMemoryLoop()

	return sc
}

func (sc *SemanticCache) generateKey(toolName, canonicalArgs string) string {
	hasher := sha256.New()
	hasher.Write([]byte(toolName))
	hasher.Write([]byte(":"))
	hasher.Write([]byte(canonicalArgs))
	return sc.keyPrefix + hex.EncodeToString(hasher.Sum(nil))
}

func (sc *SemanticCache) Get(ctx context.Context, toolName, canonicalArgs string) (*CachedDecision, bool) {
	start := time.Now()
	key := sc.generateKey(toolName, canonicalArgs)

	if sc.isRedisUp && sc.rdb != nil {
		val, err := sc.rdb.Get(ctx, key).Result()
		if err == nil {
			var cd CachedDecision
			if err := json.Unmarshal([]byte(val), &cd); err == nil {
				sc.recordHit()
				cd.ResolvedTier = "Cache"
				elapsed := float64(time.Since(start).Nanoseconds()) / 1e6
				if elapsed < 0.001 {
					elapsed = 0.001
				}
				cd.TotalLatencyMs = elapsed
				return &cd, true
			}
		}
	}

	if v, ok := sc.memCache.Load(key); ok {
		entry := v.(memoryEntry)
		if time.Now().Before(entry.expiresAt) {
			sc.recordHit()
			res := entry.data
			res.ResolvedTier = "Cache"
			elapsed := float64(time.Since(start).Nanoseconds()) / 1e6
			if elapsed < 0.001 {
				elapsed = 0.001
			}
			res.TotalLatencyMs = elapsed
			return &res, true
		} else {
			sc.memCache.Delete(key)
		}
	}

	sc.recordMiss()
	return nil, false
}

func (sc *SemanticCache) Set(ctx context.Context, toolName, canonicalArgs string, decision CachedDecision) {
	key := sc.generateKey(toolName, canonicalArgs)
	decision.CachedAt = time.Now().UTC()

	if sc.isRedisUp && sc.rdb != nil {
		bytesData, err := json.Marshal(decision)
		if err == nil {
			_ = sc.rdb.Set(ctx, key, bytesData, sc.defaultTTL).Err()
		}
	}

	sc.memCache.Store(key, memoryEntry{
		data:      decision,
		expiresAt: time.Now().Add(sc.defaultTTL),
	})
}

func (sc *SemanticCache) recordHit() {
	sc.statsMu.Lock()
	sc.statsHits++
	sc.statsMu.Unlock()
}

func (sc *SemanticCache) recordMiss() {
	sc.statsMu.Lock()
	sc.statsMisses++
	sc.statsMu.Unlock()
}

func (sc *SemanticCache) GetStats() (uint64, uint64, float64) {
	sc.statsMu.RLock()
	defer sc.statsMu.RUnlock()
	total := sc.statsHits + sc.statsMisses
	ratio := 0.0
	if total > 0 {
		ratio = float64(sc.statsHits) / float64(total) * 100.0
	}
	return sc.statsHits, sc.statsMisses, ratio
}

func (sc *SemanticCache) cleanupMemoryLoop() {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		now := time.Now()
		sc.memCache.Range(func(k, v interface{}) bool {
			entry := v.(memoryEntry)
			if now.After(entry.expiresAt) {
				sc.memCache.Delete(k)
			}
			return true
		})
	}
}
