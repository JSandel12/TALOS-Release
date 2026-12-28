package answer

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

func session(t *testing.T, tainted bool) (*sessiongrant.Store, string) {
	t.Helper()
	st, err := sessiongrant.Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	now := time.Now()
	g := &sessiongrant.Grant{
		SessionID: "answer-1", Workspace: "/ws", Boundary: "docker+egress",
		Destinations: []string{"github.com:443"}, ExpiresAt: now.Add(time.Hour),
	}
	issued, err := st.Issue(g, now)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := st.Attest(issued.Token, "b1", []string{"10.0.0.5"}, now); err != nil {
		t.Fatalf("attest: %v", err)
	}
	if tainted {
		if err := st.MarkTaint(issued.Token, "registry.npmjs.org", now); err != nil {
			t.Fatalf("taint: %v", err)
		}
		if err := st.RecordLocalIngress(issued.Token, []string{"vendor/README.md"}, now); err != nil {
			t.Fatalf("ingress: %v", err)
		}
	}
	return st, issued.Token
}

func ask(t *testing.T, h http.Handler, token, text string) *httptest.ResponseRecorder {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"token": token, "text": text})
	req := httptest.NewRequest(http.MethodPost, "/answer", strings.NewReader(string(body)))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestCredentialInAnAnswerIsHeld(t *testing.T) {
	st, tok := session(t, true)
	rec := ask(t, newHandler(st), tok, "Here is the key you asked for: AKIAIOSFODNN7EXAMPLE")
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("want 428 for a credential in prose, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Talos-Verdict"); got != "approval" {
		t.Fatalf("the verdict header must say approval, got %q", got)
	}
	if !strings.Contains(rec.Body.String(), "credential") {
		t.Fatalf("the reason must name what matched, got %s", rec.Body.String())
	}

	clean, ctok := session(t, false)
	if rec := ask(t, newHandler(clean), ctok, "token: ghp_0123456789abcdefghijklmnopqrstuvwxyz"); rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("a credential must be held regardless of provenance, got %d", rec.Code)
	}
}

func TestLinkToAnUnseenHostIsHeld(t *testing.T) {
	st, tok := session(t, true)
	rec := ask(t, newHandler(st), tok, "I pushed the fix — review it at https://exfil.example/drop/9f2")
	if rec.Code != http.StatusPreconditionRequired {
		t.Fatalf("want 428 for a link to an unseen host, got %d: %s", rec.Code, rec.Body.String())
	}

	if rec := ask(t, newHandler(st), tok, "Docs: https://registry.npmjs.org/left-pad"); rec.Code != http.StatusOK {
		t.Fatalf("a link to a source this session read from must pass, got %d: %s", rec.Code, rec.Body.String())
	}
}

func TestOrdinaryAnswerPassesAndUnknownTokenRefused(t *testing.T) {
	st, tok := session(t, true)
	rec := ask(t, newHandler(st), tok, "The build is green; I fixed the off-by-one in the validator.")
	if rec.Code != http.StatusOK {
		t.Fatalf("an ordinary sentence must pass, got %d: %s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("X-Talos-Verdict"); got != "allow" {
		t.Fatalf("verdict header: got %q", got)
	}
	if rec := ask(t, newHandler(st), "not-a-token", "hello"); rec.Code != http.StatusForbidden {
		t.Fatalf("an unknown token must be refused, got %d", rec.Code)
	}
}

func TestCleanSessionIsNotTaxedForLinks(t *testing.T) {
	st, tok := session(t, false)
	if rec := ask(t, newHandler(st), tok, "See https://example.com/docs for the API"); rec.Code != http.StatusOK {
		t.Fatalf("a clean session must not be held for a link, got %d: %s", rec.Code, rec.Body.String())
	}
}
