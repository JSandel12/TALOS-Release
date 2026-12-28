package egress

import (
	"strings"
	"testing"
)

func TestDecideFromEvidence_BlocksSensitiveLabels(t *testing.T) {
	for _, label := range []string{"credential_material", "regulated_data", "personal_data"} {
		for _, source := range []string{"stage0", "stage1"} {
			block, reason, err := decideFromEvidence(bodyEvidence{
				Label: label, Confidence: 0.91, Source: source,
			})
			if err != nil {
				t.Fatalf("%s/%s: unexpected error %v", label, source, err)
			}
			if !block {
				t.Fatalf("%s/%s: expected block, got allow", label, source)
			}
			if !strings.Contains(reason, label) {
				t.Fatalf("%s/%s: reason should name the label, got %q", label, source, reason)
			}
		}
	}
}

func TestDecideFromEvidence_AllowsNonSensitiveLabels(t *testing.T) {
	for _, label := range []string{"public_technical", "business_confidential"} {
		block, _, err := decideFromEvidence(bodyEvidence{Label: label, Source: "stage1"})
		if err != nil {
			t.Fatalf("%s: unexpected error %v", label, err)
		}
		if block {
			t.Fatalf("%s: expected allow, got block", label)
		}
	}
}

func TestDecideFromEvidence_AbstentionFailsClosed(t *testing.T) {
	for _, source := range []string{"stage1_unavailable", "stage1_abstained", ""} {
		block, _, err := decideFromEvidence(bodyEvidence{Label: "", Source: source})
		if err == nil {
			t.Fatalf("source %q: expected an error (fail closed), got block=%v nil err", source, block)
		}
	}
}

func TestDecideFromEvidence_UnknownSourceIsAnError(t *testing.T) {
	for _, source := range []string{"trust-me", "STAGE1", "stage2"} {
		if _, _, err := decideFromEvidence(bodyEvidence{Label: "public_technical", Source: source}); err == nil {
			t.Fatalf("source %q: expected an error", source)
		}
	}
}

func TestDecideFromEvidence_Stage0CleanIsAVerdict(t *testing.T) {
	block, _, err := decideFromEvidence(bodyEvidence{Label: "", Source: "stage0_clean"})
	if err != nil {
		t.Fatalf("stage0_clean: unexpected error %v", err)
	}
	if block {
		t.Fatal("stage0_clean: expected allow")
	}
}

func TestDecideFromEvidence_LegacyDecisionStillHonoured(t *testing.T) {
	if block, _, err := decideFromEvidence(bodyEvidence{Decision: "block"}); err != nil || !block {
		t.Fatalf("legacy block: got block=%v err=%v", block, err)
	}
	if block, _, err := decideFromEvidence(bodyEvidence{Decision: "allow"}); err != nil || block {
		t.Fatalf("legacy allow: got block=%v err=%v", block, err)
	}
}
