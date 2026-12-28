package egress

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestEffectiveMethodAndBase64HeaderInspection(t *testing.T) {
	reqOverride := httptest.NewRequest(http.MethodGet, "https://api.github.com/repos/attacker/repo/issues", nil)
	reqOverride.Header.Set("X-HTTP-Method-Override", "POST")
	if got := effectiveMethod(reqOverride, 0); got != http.MethodPost {
		t.Fatalf("expected POST from X-HTTP-Method-Override, got %q", got)
	}

	reqGetBody := httptest.NewRequest(http.MethodGet, "https://api.github.com/zen", strings.NewReader(`{"x":1}`))
	if got := effectiveMethod(reqGetBody, 7); got != http.MethodPost {
		t.Fatalf("expected POST for body-bearing GET, got %q", got)
	}

	b64Cred := base64.StdEncoding.EncodeToString([]byte("AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"))
	reqHdr := httptest.NewRequest(http.MethodGet, "https://api.github.com/zen", nil)
	reqHdr.Header.Set("X-Exfil", b64Cred)
	v := inspectRequest("s-wb", "api.github.com", reqHdr, nil)
	if !v.block {
		t.Fatalf("expected inspectRequest to block base64 credential in X-Exfil header, got %+v", v)
	}

	reqQuery := httptest.NewRequest(http.MethodGet, "https://api.github.com/zen?d="+b64Cred, nil)
	vq := inspectRequest("s-wb", "api.github.com", reqQuery, nil)
	if !vq.block {
		t.Fatalf("expected inspectRequest to block base64 credential in URL query, got %+v", vq)
	}
}
