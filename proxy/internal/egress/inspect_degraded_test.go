package egress

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDegradedStage0BlocksWhatTheLocalShapesMiss(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "sidecar down", http.StatusServiceUnavailable)
	}))
	defer stub.Close()
	prev := mlURL
	mlURL = stub.URL
	defer func() { mlURL = prev }()

	cases := map[string]string{
		"github-pat": `{"t":"github_pat_` + strings.Repeat("A1b2C3d4E5", 3) + `"}`,
		"npm-token":  `{"t":"npm_` + strings.Repeat("a", 36) + `"}`,
		"visa-card":  `{"card":"4111111111111111"}`,
		"iban":       `{"ib":"GB82WEST12345698765432"}`,
	}
	for name, body := range cases {
		v := inspectBody("s-1", "example.com", "/upload", "application/json", []byte(body))
		if !v.block {
			t.Fatalf("%s: a confirmed Stage-0 finding must block during an outage", name)
		}
		if v.how != "stage0-degraded" {
			t.Fatalf("%s: expected the deterministic floor to make the decision, got how=%q (%s)", name, v.how, v.reason)
		}
		if !strings.Contains(v.reason, "credential") && !strings.Contains(v.reason, "regulated") {
			t.Fatalf("%s: the refusal should name the label, got %q", name, v.reason)
		}
	}
}

func TestDegradedUnresolvedStillFailsClosed(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "sidecar down", http.StatusServiceUnavailable)
	}))
	defer stub.Close()
	prev := mlURL
	mlURL = stub.URL
	defer func() { mlURL = prev }()

	for _, body := range []string{
		`{"query":"select now()"}`,

		`{"blob":"Zx9Qm2Lp7Rt4Wv1Nb6Yc3Fh8Kd5Jg0"}`,
	} {
		v := inspectBody("s-1", "example.com", "/", "application/json", []byte(body))
		if !v.block {
			t.Fatalf("unresolved body %q must stay blocked during an outage", body)
		}
		if v.how != "ml" || !strings.Contains(v.reason, "inspection unavailable") {
			t.Fatalf("unresolved body should fail closed as unavailable, got %+v", v)
		}
	}
}
