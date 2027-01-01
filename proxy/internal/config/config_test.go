package config

import "testing"

func TestSemanticCacheDefaultsOff(t *testing.T) {
	for _, raw := range []string{"", "off", "OFF", "false", "0", "no", "nonsense"} {
		c := &Config{SemanticCache: raw}
		if c.SemanticCacheEnabled() {
			t.Errorf("SemanticCacheEnabled(%q) = true, want false (disabled unless asked)", raw)
		}
	}
	for _, raw := range []string{"on", "ON", " true ", "1", "yes", "enabled"} {
		c := &Config{SemanticCache: raw}
		if !c.SemanticCacheEnabled() {
			t.Errorf("SemanticCacheEnabled(%q) = false, want true", raw)
		}
	}
}

func TestSemanticCacheFromEnv(t *testing.T) {
	t.Setenv("TALOS_SEMANTIC_CACHE", "")
	if cfg := LoadConfig(); cfg.SemanticCacheEnabled() {
		t.Fatalf("unset TALOS_SEMANTIC_CACHE must leave the verdict cache disabled")
	}
	t.Setenv("TALOS_SEMANTIC_CACHE", "on")
	if cfg := LoadConfig(); !cfg.SemanticCacheEnabled() {
		t.Fatalf("TALOS_SEMANTIC_CACHE=on did not enable the verdict cache")
	}
}

func TestProductTelemetryPathKeepsTheSinksApart(t *testing.T) {
	cases := []struct {
		name      string
		analytics string
		product   string
		want      string
	}{
		{"derived from the analytics path", "./telemetry.jsonl", "", "./telemetry_events.jsonl"},
		{"derivation keeps the directory", "./bench/_live_telemetry_shipped.jsonl", "", "./bench/_live_telemetry_shipped_events.jsonl"},
		{"explicit override wins", "./telemetry.jsonl", "./events.jsonl", "./events.jsonl"},
		{"override is trimmed", "./telemetry.jsonl", "  ./events.jsonl  ", "./events.jsonl"},
		{"extension-less analytics path", "./telemetry", "", "./telemetry_events"},
		{"no analytics path at all", "", "", "telemetry_events.jsonl"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{TelemetryPath: tc.analytics, TelemetryProductPath: tc.product}
			got := c.ProductTelemetryPath()
			if got != tc.want {
				t.Fatalf("ProductTelemetryPath() = %q, want %q", got, tc.want)
			}
			if tc.product == "" && tc.analytics != "" && got == c.TelemetryPath {
				t.Fatalf("product sink resolved to the analytics file %q", c.TelemetryPath)
			}
		})
	}
}

func TestInvariantSetDefault(t *testing.T) {
	cases := []struct {
		name             string
		raw              string
		wantName         string
		wantLegacy       bool
		wantDefaultLayer bool
	}{
		{"default empty is default", "", "default", false, true},
		{"explicit default", "default", "default", false, true},
		{"union runs both", "union", "union", true, true},
		{"legacy runs only the table", "legacy", "legacy", true, false},
		{"case/space insensitive", "  Legacy ", "legacy", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := &Config{InvariantSet: tc.raw}
			if got := c.InvariantSetName(); got != tc.wantName {
				t.Fatalf("InvariantSetName(%q) = %q, want %q", tc.raw, got, tc.wantName)
			}
			if got := c.LegacyInvariants(); got != tc.wantLegacy {
				t.Fatalf("LegacyInvariants(%q) = %v, want %v", tc.raw, got, tc.wantLegacy)
			}
			if got := c.DefaultInvariants(); got != tc.wantDefaultLayer {
				t.Fatalf("DefaultInvariants(%q) = %v, want %v", tc.raw, got, tc.wantDefaultLayer)
			}
		})
	}
}

func TestInvariantSetDefaultFromEnv(t *testing.T) {
	t.Setenv("TALOS_INVARIANT_SET", "")
	if cfg := LoadConfig(); cfg.LegacyInvariants() {
		t.Fatalf("unset TALOS_INVARIANT_SET enabled the legacy invariant table")
	}
	t.Setenv("TALOS_INVARIANT_SET", "legacy")
	if cfg := LoadConfig(); !cfg.LegacyInvariants() {
		t.Fatalf("TALOS_INVARIANT_SET=legacy did not enable the legacy invariant table")
	}
}

func TestProductTelemetryPathFromEnv(t *testing.T) {
	t.Setenv("TELEMETRY_PATH", "./bench/_live_telemetry_shipped.jsonl")
	t.Setenv("TELEMETRY_PRODUCT_PATH", "")
	if got := LoadConfig().ProductTelemetryPath(); got != "./bench/_live_telemetry_shipped_events.jsonl" {
		t.Fatalf("derived product path = %q, want the analytics path with _events inserted", got)
	}
	t.Setenv("TELEMETRY_PRODUCT_PATH", "./bench/_live_events_shipped.jsonl")
	if got := LoadConfig().ProductTelemetryPath(); got != "./bench/_live_events_shipped.jsonl" {
		t.Fatalf("explicit product path = %q, want the env value verbatim", got)
	}
}
