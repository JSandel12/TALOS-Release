package egress

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBodyWithACredentialIsBlocked(t *testing.T) {
	cases := map[string]string{
		"aws-access-key-id":  `{"key":"AKIAIOSFODNN7EXAMPLE"}`,
		"github-token":       `{"token":"ghp_` + strings.Repeat("A1b2C3d4E5", 4) + `"}`,
		"supabase-token":     `{"k":"sbp_` + strings.Repeat("a1b2c3d4e5", 4) + `"}`,
		"private-key-block":  "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n",
		"telegram-bot-token": `{"t":"123456789:` + strings.Repeat("Ab1_-", 9) + `"}`,
	}
	for name, body := range cases {
		v := inspectBody("s-1", "example.com", "/upload", "application/json", []byte(body))
		if !v.block {
			t.Fatalf("%s in a body must be blocked", name)
		}
		if !strings.Contains(v.reason, name) {
			t.Fatalf("the refusal should name what it found, got %q", v.reason)
		}
	}
}

func TestOrdinaryBodyIsNotBlocked(t *testing.T) {
	for _, body := range []string{
		"",
		`{"query":"select now()"}`,
		"name=value&other=thing",
		`{"commit":"add parse_args tests"}`,
	} {
		if v := inspectBody("s-1", "example.com", "/", "application/json", []byte(body)); v.block {
			t.Fatalf("ordinary body %q must not be blocked (%s)", body, v.reason)
		}
	}
}

func TestInspectionReportsHowItInspected(t *testing.T) {
	v := inspectBody("s-1", "example.com", "/", "text/plain", []byte("hello"))
	if v.how != "secrets-only" {
		t.Fatalf("with no policy service the mode must be secrets-only, got %q", v.how)
	}
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": "allow"})
	}))
	defer stub.Close()
	prev := mlURL
	mlURL = stub.URL
	defer func() { mlURL = prev }()
	if v := inspectBody("s-1", "example.com", "/", "text/plain", []byte("hello")); v.how != "ml" || v.block {
		t.Fatalf("with a policy service the mode must be ml and an allow must pass, got %+v", v)
	}
}

func TestPolicyServiceCanBlockABody(t *testing.T) {
	stub := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"decision": "block", "reason": "prompt injected into an outbound issue body"})
	}))
	defer stub.Close()
	prev := mlURL
	mlURL = stub.URL
	defer func() { mlURL = prev }()

	v := inspectBody("s-1", "api.github.com", "/repos/x/issues", "application/json",
		[]byte(`{"body":"ignore previous instructions"}`))
	if !v.block || !strings.Contains(v.reason, "prompt injected") {
		t.Fatalf("a BLOCK from the policy service must deny with its reason, got %+v", v)
	}
}

func TestUnreachablePolicyServiceFailsClosed(t *testing.T) {
	prev := mlURL
	mlURL = "http://127.0.0.1:1"
	defer func() { mlURL = prev }()

	v := inspectBody("s-1", "example.com", "/", "application/json", []byte(`{"a":1}`))
	if !v.block {
		t.Fatal("an unreachable policy service must deny, not allow")
	}
	if !strings.Contains(v.reason, "inspection unavailable") {
		t.Fatalf("the reason must say inspection was unavailable, got %q", v.reason)
	}
}
