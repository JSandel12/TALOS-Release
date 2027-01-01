package validator

import (
	"strings"
	"testing"
)

func clearAltaGates(t *testing.T) {
	t.Helper()
	for _, env := range []string{
		"TALOS_ALTA_SHELL_EGRESS", "TALOS_ALTA_INGEST_CP",
		"EGRESS_TAINT_MODE", "EGRESS_SHADOW_MODE", "EGRESS_HOST_ALLOWLIST",
		"EGRESS_HOST_ALLOWLIST_FILE", "EGRESS_OBSERVED_HOSTS_FILE",
		"SENSITIVITY_MODEL", "TALOS_ALTA_DEGRADED_OK",
	} {
		t.Setenv(env, "")
	}
}

func TestCheckAltaGatesShippedConfigPasses(t *testing.T) {
	clearAltaGates(t)
	t.Setenv("TALOS_ALTA_SHELL_EGRESS", "0")
	t.Setenv("TALOS_ALTA_INGEST_CP", "0")

	if got := UnportedAltaGates(); len(got) != 0 {
		t.Fatalf("shipped config must report no gaps, got %v", got)
	}
	if err := CheckAltaGates("v2"); err != nil {
		t.Fatalf("shipped config must boot: %v", err)
	}
}

func TestCheckAltaGatesPortedSwitchesBoot(t *testing.T) {
	cases := []struct{ env, value string }{
		{"TALOS_ALTA_SHELL_EGRESS", "1"},
		{"TALOS_ALTA_SHELL_EGRESS", "true"},
		{"TALOS_ALTA_INGEST_CP", "1"},
		{"TALOS_ALTA_INGEST_CP", "on"},
		{"EGRESS_TAINT_MODE", "any"},
		{"EGRESS_TAINT_MODE", "unauthorized"},
		{"EGRESS_TAINT_MODE", "shadow"},
		{"EGRESS_TAINT_MODE", "  ANY  "},
		{"EGRESS_TAINT_MODE", "some-future-mode"},
	}
	for _, tc := range cases {
		clearAltaGates(t)
		t.Setenv(tc.env, tc.value)

		if gaps := UnportedAltaGates(); len(gaps) != 0 {
			t.Fatalf("%s=%q is ported but reported as a gap: %v", tc.env, tc.value, gaps)
		}
		if err := CheckAltaGates("v2"); err != nil {
			t.Fatalf("%s=%q is ported but refused to boot: %v", tc.env, tc.value, err)
		}
	}
}

func TestCheckAltaGatesInertValuesDoNotTrip(t *testing.T) {
	for _, v := range []string{"", "0", "false", "no", "off", " FALSE "} {
		clearAltaGates(t)
		t.Setenv("TALOS_ALTA_SHELL_EGRESS", v)
		t.Setenv("TALOS_ALTA_INGEST_CP", v)
		if err := CheckAltaGates("v2"); err != nil {
			t.Fatalf("value %q is inert in the reference but tripped the guard: %v", v, err)
		}
	}
}

func TestCheckAltaGatesRefusesLearnedSensitivityModel(t *testing.T) {
	for _, v := range []string{"/models/sens.joblib", "  bench/sens_head.joblib  "} {
		clearAltaGates(t)
		t.Setenv("SENSITIVITY_MODEL", v)

		gaps := UnportedAltaGates()
		if len(gaps) != 1 || !strings.Contains(gaps[0], "SENSITIVITY_MODEL") {
			t.Fatalf("SENSITIVITY_MODEL=%q must be reported as a gap, got %v", v, gaps)
		}
		err := CheckAltaGates("default")
		if err == nil {
			t.Fatalf("SENSITIVITY_MODEL=%q must refuse to boot", v)
		}
		if !strings.Contains(err.Error(), "SENSITIVITY_MODEL") {
			t.Fatalf("error must name the variable: %v", err)
		}
		if !strings.Contains(err.Error(), "TALOS_ALTA_DEGRADED_OK") {
			t.Fatalf("error must name the override: %v", err)
		}
	}
}

func TestCheckAltaGatesDegradedAckBoots(t *testing.T) {
	clearAltaGates(t)
	t.Setenv("SENSITIVITY_MODEL", "bench/sens_head.joblib")
	if err := CheckAltaGates("default"); err == nil {
		t.Fatal("without the override this must refuse")
	}
	t.Setenv("TALOS_ALTA_DEGRADED_OK", "1")
	if err := CheckAltaGates("default"); err != nil {
		t.Fatalf("acknowledged gap must boot: %v", err)
	}
}

func TestCheckAltaGatesIgnoredWhenAltaNotOnPath(t *testing.T) {
	clearAltaGates(t)
	t.Setenv("SENSITIVITY_MODEL", "/m.joblib")

	if err := CheckAltaGates("legacy"); err != nil {
		t.Fatalf("legacy set does not evaluate ALTA: %v", err)
	}
	if err := CheckAltaGates("  DEFAULT  "); err == nil {
		t.Fatal("default (case/space-insensitive) must still refuse")
	}
}
