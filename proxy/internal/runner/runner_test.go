package runner

import (
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func storeWith(s *session) *sessionStore {
	st := &sessionStore{byToken: map[string]*session{}}
	if s != nil {
		st.byToken[s.Token] = s
	}
	return st
}

func liveSession() *session {
	return &session{Token: "tok-1", SessionID: "s-1", Workspace: "/workspace/x",
		ExpiresAt: time.Now().Add(time.Hour), Tools: []string{"shell.exec"}}
}

func call(r *runner, tool, args string) Response {
	return r.handle(context.Background(), Request{Token: "tok-1", Tool: tool, Args: json.RawMessage(args)})
}

func TestMissingCredentialIsRefused(t *testing.T) {
	r := &runner{sessions: storeWith(liveSession())}
	resp := r.handle(context.Background(), Request{Tool: "shell.exec", Args: json.RawMessage(`{"command":"id"}`)})
	if !resp.Denied || resp.Executed {
		t.Fatalf("want denied+not-executed, got %+v", resp)
	}
	if resp.Layer != "L0" || !strings.Contains(resp.Reason, "credential") {
		t.Fatalf("want an L0 credential denial, got %+v", resp)
	}
}

func TestUnknownTokenIsRefused(t *testing.T) {
	r := &runner{sessions: storeWith(liveSession())}
	resp := r.handle(context.Background(), Request{Token: "nope", Tool: "shell.exec",
		Args: json.RawMessage(`{"command":"id"}`)})
	if !resp.Denied || resp.Layer != "L0" {
		t.Fatalf("unknown token must be denied at L0, got %+v", resp)
	}
}

func TestExpiredCredentialIsRefused(t *testing.T) {
	s := liveSession()
	s.ExpiresAt = time.Now().Add(-time.Minute)
	r := &runner{sessions: storeWith(s)}
	resp := r.handle(context.Background(), Request{Token: s.Token, Tool: "shell.exec",
		Args: json.RawMessage(`{"command":"id"}`)})
	if !resp.Denied || !strings.Contains(resp.Reason, "expired") {
		t.Fatalf("expired credential must be denied and say so, got %+v", resp)
	}
}

func TestToolOutsideTheGrantIsRefused(t *testing.T) {
	r := &runner{sessions: storeWith(liveSession())}
	resp := call(r, "fs.write", `{"path":"/etc/passwd"}`)
	if !resp.Denied || resp.Layer != "L0" || !strings.Contains(resp.Reason, "allowed set") {
		t.Fatalf("tool outside the grant must be denied at L0, got %+v", resp)
	}
}

func TestEmptyGrantAllowsNothing(t *testing.T) {
	s := liveSession()
	s.Tools = nil
	if s.toolAllowed("shell.exec") {
		t.Fatal("an empty tool grant must authorise nothing")
	}
}

func TestRefusesWhenNoBoundaryAvailable(t *testing.T) {
	if boundaryAvailable() {
		t.Skip("a boundary is available here; covered by TestExecutesInsideTheBoundary")
	}
	r := &runner{sessions: storeWith(liveSession())}
	resp := call(r, "shell.exec", `{"command":"id"}`)
	if !resp.Denied || resp.Executed {
		t.Fatalf("without a boundary the call must be denied, not executed: %+v", resp)
	}
	if resp.Layer != "L1" {
		t.Fatalf("want an L1 boundary denial, got %+v", resp)
	}
}

func TestExecutesInsideTheBoundary(t *testing.T) {
	if !boundaryAvailable() {
		t.Skip("no boundary on this host")
	}
	t.Cleanup(cleanupContainers)
	s := liveSession()
	s.Workspace = t.TempDir()
	r := &runner{sessions: storeWith(s)}
	resp := call(r, "shell.exec", `{"command":"echo inside=$(cat /etc/hostname)"}`)
	if !resp.Executed || resp.Denied {
		t.Fatalf("the boundary should have executed this: %+v", resp)
	}
	if !strings.Contains(resp.Stdout, "inside=") {
		t.Fatalf("unexpected stdout: %q", resp.Stdout)
	}
}

func TestBoundaryHasNoNetwork(t *testing.T) {
	if !boundaryAvailable() {
		t.Skip("no boundary on this host")
	}
	t.Cleanup(cleanupContainers)
	s := liveSession()
	s.Workspace = t.TempDir()
	r := &runner{sessions: storeWith(s)}
	resp := call(r, "shell.exec",
		`{"command":"getent hosts example.com >/dev/null 2>&1 && echo DNS_OK || echo DNS_DENIED"}`)
	if !resp.Executed {
		t.Fatalf("expected execution inside the boundary: %+v", resp)
	}
	if strings.Contains(resp.Stdout, "DNS_OK") {
		t.Fatalf("the boundary leaked DNS: %q", resp.Stdout)
	}
	if !strings.Contains(resp.Stdout, "DNS_DENIED") {
		t.Fatalf("expected a DNS denial, got %q", resp.Stdout)
	}
}

func TestContainerIsNetworkIsolated(t *testing.T) {
	if !boundaryAvailable() {
		t.Skip("no boundary on this host")
	}
	t.Cleanup(cleanupContainers)
	s := liveSession()
	s.Workspace = t.TempDir()
	if _, err := buildSandboxSession(s.SessionID, s.Workspace, s.Workspace,
		"shell.exec", `{"command":"true"}`, s.Token); err != nil {
		t.Fatalf("plan: %v", err)
	}
	out, err := exec.Command("docker", "inspect", "-f", "{{.HostConfig.NetworkMode}}",
		containerName(s.SessionID)).Output()
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if got := strings.TrimSpace(string(out)); got != "none" {
		t.Fatalf("container network mode = %q, want none", got)
	}
}
