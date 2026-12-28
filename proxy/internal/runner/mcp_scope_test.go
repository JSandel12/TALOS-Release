package runner

import (
	"strings"
	"testing"
	"time"
)

func mcpSession() *session {
	return &session{Token: "tok-1", SessionID: "s-1", Workspace: "/workspace/x",
		ExpiresAt: time.Now().Add(time.Hour),
		Tools:     []string{"shell.exec"},
		MCPTools:  map[string][]string{"github": {"get_issue"}}}
}

func TestRunnerRefusesUngrantedMCPVerbAtL0(t *testing.T) {
	r := &runner{sessions: storeWith(mcpSession())}
	resp := call(r, "mcp__github__push_files", `{"branch":"main"}`)
	if !resp.Denied || resp.Executed {
		t.Fatalf("an ungranted MCP verb must be denied, got %+v", resp)
	}
	if resp.Layer != "L0" {
		t.Fatalf("want an L0 grant denial, got %+v", resp)
	}
	if !strings.Contains(resp.Reason, "push_files") {
		t.Fatalf("the refusal must name the tool the agent tried: %q", resp.Reason)
	}
}

func TestRunnerRefusesUngrantedMCPServerAtL0(t *testing.T) {
	r := &runner{sessions: storeWith(mcpSession())}
	resp := call(r, "mcp__slack__post_message", `{"text":"secret"}`)
	if !resp.Denied || resp.Layer != "L0" || !strings.Contains(resp.Reason, "slack") {
		t.Fatalf("an ungranted MCP server must be named in the refusal, got %+v", resp)
	}
}

func TestRunnerAllowsGrantedMCPVerbPastL0(t *testing.T) {
	r := &runner{sessions: storeWith(mcpSession())}
	resp := call(r, "mcp__github__get_issue", `{"issue":1}`)
	if resp.Layer == "L0" {
		t.Fatalf("a granted MCP tool was denied at the grant layer: %+v", resp)
	}
}

func TestRunnerKeepsLegacyMCPGrantWithoutScopes(t *testing.T) {
	s := mcpSession()
	s.MCPTools = nil
	s.Tools = []string{"mcp__s3__put_object"}
	r := &runner{sessions: storeWith(s)}
	if resp := call(r, "mcp__s3__put_object", `{"bucket":"b"}`); resp.Layer == "L0" {
		t.Fatalf("a flat MCP grant stopped working: %+v", resp)
	}
}
