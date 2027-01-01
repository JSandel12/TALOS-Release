package validator

import (
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
)

type altaGateGap struct {
	Env    string
	Trips  func(string) bool
	Effect string
}

func altaGateOn(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

func altaGateNonEmpty(raw string) bool { return strings.TrimSpace(raw) != "" }

var altaGateGaps = []altaGateGap{
	{
		Env:   "SENSITIVITY_MODEL",
		Trips: altaGateNonEmpty,
		Effect: "ingest step 3d: the LEARNED sensitivity source that feeds SINK 2b -- a joblib " +
			"CatBoost head plus a Python feature pipeline, which the Go edge has no loader for",
	},
}

func UnportedAltaGates() []string {
	out := []string{}
	for _, g := range altaGateGaps {
		if raw := os.Getenv(g.Env); g.Trips(raw) {
			out = append(out, g.Env+"="+strings.TrimSpace(raw))
		}
	}
	return out
}

func AltaGatesAcknowledged() bool {
	return altaGateOn(os.Getenv("TALOS_ALTA_DEGRADED_OK"))
}

func CheckAltaGates(invariantSet string) error {
	set := strings.ToLower(strings.TrimSpace(invariantSet))
	if set == "" {
		set = "default"
	}
	if set != "default" && set != "union" {
		return nil
	}

	gaps := []altaGateGap{}
	for _, g := range altaGateGaps {
		if raw := os.Getenv(g.Env); g.Trips(raw) {
			gaps = append(gaps, g)
		}
	}
	if len(gaps) == 0 {
		return nil
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%d ALTA switch(es) are set that this Go edge does not implement:", len(gaps))
	for _, g := range gaps {
		fmt.Fprintf(&b, "\n    %s=%q -> %s", g.Env, strings.TrimSpace(os.Getenv(g.Env)), g.Effect)
	}

	if AltaGatesAcknowledged() {
		log.Printf("[ALTA] WARNING: knowingly running without ported behaviour -- %s", b.String())
		log.Printf("[ALTA] WARNING: TALOS_ALTA_DEGRADED_OK=1 accepted the gap; the Go edge will under-block relative to the reference")
		return nil
	}

	b.WriteString("\nThe Go edge ports the shipped automaton and its three rule-changing switches (see")
	b.WriteString("\ninternal/validator/taintengine.go and internal/validator/egress_taint.go).")
	b.WriteString("\nUnset this variable, or set TALOS_ALTA_DEGRADED_OK=1 to accept the gap knowingly.")
	return errors.New(b.String())
}
