package egress

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

func TestProxyRefusesLocalDestinationEvenIfTheFileAllowsIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "grants.json")

	doc := `{"grants":[{"token":"tampered","session_id":"s-1","workspace":"/ws",
		"allowed_tools":["shell.exec"],
		"allowed_destinations":["127.0.0.1","localhost:6379","169.254.169.254"],
		"boundary_kind":"docker+egress","attested":true,"boundary_addrs":["` + testPeer + `"],
		"expires_at":"2099-01-01T00:00:00Z"}]}`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	s, err := sessiongrant.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	for _, tc := range []struct{ host, port string }{
		{"127.0.0.1", "6379"},
		{"localhost", "6379"},
		{"169.254.169.254", "80"},
	} {
		ok, why, _ := decision(s, "tampered", tc.host, tc.port, testPeer, time.Now())
		if ok {
			t.Fatalf("%s:%s must be refused even though the file allows it", tc.host, tc.port)
		}
		if !strings.Contains(why, "chokepoint") {
			t.Fatalf("the reason should say the chokepoint would dial its own namespace, got %q", why)
		}
	}
}
