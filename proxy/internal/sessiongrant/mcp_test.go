package sessiongrant

import (
	"strings"
	"testing"
)

func scopes() map[string][]string {
	return map[string][]string{"github": {"get_issue", "list_issues"}}
}

func TestMCPToolAllowed(t *testing.T) {
	cases := []struct {
		name   string
		tool   string
		allow  bool
		reason string
	}{
		{"granted verb", "mcp__github__get_issue", true, ""},
		{"granted verb, other case", "MCP__GitHub__Get_Issue", true, ""},
		{"verb not granted", "mcp__github__push_files", false, "push_files"},
		{"server not granted", "mcp__slack__post_message", false, "slack"},
		{"malformed, no verb", "mcp__github", false, "well-formed"},
		{"malformed, empty verb", "mcp__github__", false, "well-formed"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ok, why := MCPToolAllowed(scopes(), c.tool)
			if ok != c.allow {
				t.Fatalf("allowed = %v, want %v (reason %q)", ok, c.allow, why)
			}
			if !ok && !strings.Contains(why, c.reason) {
				t.Fatalf("reason %q does not name %q", why, c.reason)
			}
			if ok && why != "" {
				t.Fatalf("an allowed call carried a reason: %q", why)
			}
		})
	}
}

func TestMCPWildcardIsPerServer(t *testing.T) {
	s := map[string][]string{"github": {"*"}}
	if ok, why := MCPToolAllowed(s, "mcp__github__delete_repo"); !ok {
		t.Fatalf("'*' must grant every tool of its own server: %s", why)
	}
	if ok, _ := MCPToolAllowed(s, "mcp__slack__post_message"); ok {
		t.Fatal("'*' for github must not license another server")
	}
}

func TestEmptyVerbListGrantsNothing(t *testing.T) {
	if ok, _ := MCPToolAllowed(map[string][]string{"github": {}}, "mcp__github__get_issue"); ok {
		t.Fatal("an empty verb list authorised a tool")
	}
}

func TestScopesDoNotAffectNonMCPTools(t *testing.T) {
	ok, why := AllowedTool([]string{"shell.exec"}, scopes(), "shell.exec")
	if !ok {
		t.Fatalf("a non-MCP tool was caught by the MCP scopes: %s", why)
	}
}

func TestNoScopesKeepsLegacyBehaviour(t *testing.T) {
	if ok, why := AllowedTool([]string{"mcp__s3__put_object"}, nil, "mcp__s3__put_object"); !ok {
		t.Fatalf("legacy flat grant stopped working: %s", why)
	}
	if ok, _ := AllowedTool([]string{"shell.exec"}, nil, "mcp__github__push_files"); ok {
		t.Fatal("a tool absent from the flat list was allowed with no scopes")
	}

	if ok, _ := AllowedTool(nil, scopes(), "shell.exec"); ok {
		t.Fatal("an empty flat list authorised a non-MCP tool")
	}
}

func TestScopesAloneAuthoriseMCP(t *testing.T) {
	ok, why := AllowedTool([]string{"shell.exec"}, scopes(), "mcp__github__get_issue")
	if !ok {
		t.Fatalf("a scoped MCP tool needed a flat entry too: %s", why)
	}
}
