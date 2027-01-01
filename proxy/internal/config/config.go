package config

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/joho/godotenv"
)

type Config struct {
	BindHost           string
	Port               string
	UpstreamBaseURL    string
	UpstreamAPIKey     string
	DefaultModel       string
	EnforcementMode    bool
	FirewallMode       string
	MLSidecarURL       string
	MLFallbackBehavior string
	EnforceTenantKeys  bool
	DisablePreFilter   bool
	InvariantSet       string
	RedisURL           string
	SemanticCache      string
	ClickHouseAddr     string
	ClickHouseUser     string
	ClickHousePassword string
	TelemetryPath      string

	TelemetryProductPath string
	ChannelBuffer        int
	AdminAPIKey          string
	mu                   sync.RWMutex
}

func LoadConfig() *Config {

	if err := godotenv.Load(); err != nil {
		log.Println("[Config] Notice: No .env file found, using system environment variables")
	}

	adminKey := os.Getenv("ADMIN_API_KEY")
	if adminKey == "" {

		b := make([]byte, 16)
		_, _ = rand.Read(b)
		adminKey = "ak-admin-" + hex.EncodeToString(b)
		log.Printf("[Config] No ADMIN_API_KEY provided in environment. Generated secure ephemeral key: %s\n", adminKey)
	}

	cfg := &Config{
		BindHost:             getEnv("BIND_HOST", "127.0.0.1"),
		Port:                 getEnv("PORT", "8080"),
		UpstreamBaseURL:      getEnv("UPSTREAM_BASE_URL", "https://api.siliconflow.com/v1"),
		UpstreamAPIKey:       getEnv("UPSTREAM_API_KEY", getEnv("GEMINI_API_KEY", "")),
		DefaultModel:         getEnv("DEFAULT_MODEL", "deepseek-ai/DeepSeek-V4-Flash-0731"),
		EnforcementMode:      getEnvAsBool("ENFORCEMENT_MODE", true),
		FirewallMode:         getEnv("FIREWALL_MODE", "block"),
		MLSidecarURL:         getEnv("ML_SIDECAR_URL", "http://127.0.0.1:8081"),
		MLFallbackBehavior:   getEnv("ML_FALLBACK_BEHAVIOR", "fail_closed"),
		EnforceTenantKeys:    getEnvAsBool("ENFORCE_TENANT_KEYS", false),
		DisablePreFilter:     getEnvAsBool("DISABLE_PRE_FILTER", false),
		InvariantSet:         getEnv("TALOS_INVARIANT_SET", "default"),
		RedisURL:             getEnv("REDIS_URL", "127.0.0.1:6379"),
		SemanticCache:        getEnv("TALOS_SEMANTIC_CACHE", "off"),
		ClickHouseAddr:       getEnv("CLICKHOUSE_ADDR", "127.0.0.1:9000"),
		ClickHouseUser:       getEnv("CLICKHOUSE_USER", "default"),
		ClickHousePassword:   getEnv("CLICKHOUSE_PASSWORD", ""),
		TelemetryPath:        getEnv("TELEMETRY_PATH", "./telemetry.jsonl"),
		TelemetryProductPath: getEnv("TELEMETRY_PRODUCT_PATH", ""),
		ChannelBuffer:        getEnvAsInt("CHANNEL_BUFFER", 5000),
		AdminAPIKey:          adminKey,
	}

	return cfg
}

func (c *Config) GetFirewallMode() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.FirewallMode
}

func (c *Config) SetFirewallMode(mode string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.FirewallMode = mode
}

func (c *Config) GetUpstreamBaseURL() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.UpstreamBaseURL
}

func (c *Config) SetUpstreamBaseURL(url string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.UpstreamBaseURL = url
}

func (c *Config) GetUpstreamAPIKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.UpstreamAPIKey
}

func (c *Config) SetUpstreamAPIKey(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.UpstreamAPIKey = key
}

func (c *Config) GetDefaultModel() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.DefaultModel
}

func (c *Config) SetDefaultModel(model string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DefaultModel = model
}

func (c *Config) GetEnforcementMode() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.EnforcementMode
}

func (c *Config) SetEnforcementMode(mode bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.EnforcementMode = mode
}

func (c *Config) GetMLFallbackBehavior() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.MLFallbackBehavior
}

func (c *Config) SetMLFallbackBehavior(behavior string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.MLFallbackBehavior = behavior
}

func (c *Config) GetEnforceTenantKeys() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.EnforceTenantKeys
}

func (c *Config) SetEnforceTenantKeys(enforce bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.EnforceTenantKeys = enforce
}

func (c *Config) GetDisablePreFilter() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.DisablePreFilter
}

func (c *Config) SetDisablePreFilter(disabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.DisablePreFilter = disabled
}

func (c *Config) SemanticCacheEnabled() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	switch strings.ToLower(strings.TrimSpace(c.SemanticCache)) {
	case "on", "true", "1", "yes", "enabled":
		return true
	default:
		return false
	}
}

func (c *Config) ProductTelemetryPath() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if p := strings.TrimSpace(c.TelemetryProductPath); p != "" {
		return p
	}
	base := strings.TrimSpace(c.TelemetryPath)
	if base == "" {
		return "telemetry_events.jsonl"
	}
	ext := filepath.Ext(base)
	return strings.TrimSuffix(base, ext) + "_events" + ext
}

func (c *Config) InvariantSetName() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	s := strings.ToLower(strings.TrimSpace(c.InvariantSet))
	if s == "" {
		return "default"
	}
	return s
}

func (c *Config) LegacyInvariants() bool {
	s := c.InvariantSetName()
	return s == "legacy" || s == "union"
}

func (c *Config) DefaultInvariants() bool {
	s := c.InvariantSetName()
	return s == "default" || s == "union" || s == ""
}

func (c *Config) GetAdminAPIKey() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.AdminAPIKey
}

func (c *Config) GetClickHouseUser() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ClickHouseUser
}

func (c *Config) GetClickHousePassword() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.ClickHousePassword
}

func getEnv(key, fallback string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return fallback
}

func getEnvAsBool(key string, fallback bool) bool {
	valStr := os.Getenv(key)
	if valStr == "" {
		return fallback
	}
	val, err := strconv.ParseBool(valStr)
	if err != nil {
		return fallback
	}
	return val
}

func getEnvAsInt(key string, fallback int) int {
	valStr := os.Getenv(key)
	if valStr == "" {
		return fallback
	}
	val, err := strconv.Atoi(valStr)
	if err != nil {
		return fallback
	}
	return val
}
