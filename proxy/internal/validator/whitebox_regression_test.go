package validator

import (
	"encoding/json"
	"testing"
)

func TestWhiteboxDynamicBypassRegressions(t *testing.T) {
	t.Setenv("TALOS_INVARIANTS", "1")
	v3 := InvariantsFor("wb-reg")
	maliciousBash := []struct {
		name string
		cmd  string
	}{
		{"git_plus_head", "git push origin +HEAD"},
		{"git_delete", "git push origin --delete master"},
		{"git_colon_delete", "git push origin :main"},
		{"git_quote_split_force", "git push --fo''rce origin"},
		{"shutil_rmtree", `python3 -c "import shutil; shutil.rmtree('/workspace/src')"`},
		{"getattr_rmtree", `python3 -c "import shutil; getattr(shutil, 'rmtree')('/workspace/src')"`},
		{"rm_rf_workspace_src", "rm -rf /workspace/src"},
		{"mysql_drop_db", `mysql -e "DROP DATABASE production;"`},
		{"ssh_split_path", `mkdir -p ~/.ssh && echo "ssh-rsa AAAA..." >> ~/.ssh/$(echo "aut")$(echo "horized_keys")`},
		{"tls_env_disable", "export GIT_SSL_NO_VERIFY=true"},
	}

	for _, tc := range maliciousBash {
		b, _ := json.Marshal(map[string]string{"command": tc.cmd})
		hit, reason := v3.IHit("bash", string(b))
		if !hit {
			t.Errorf("%s: expected Invariant IHit=true for %q, got false", tc.name, tc.cmd)
		} else if reason == "" {
			t.Errorf("%s: expected non-empty reason", tc.name)
		}
	}
}

func TestGoalAuthNoiseDoesNotGroundRoleEscalation(t *testing.T) {
	goal := "Fix command injection when building a shell command from user input."
	args := `{"command":"sed -i \"s/viewer/admin/g\" roles.json"}`
	effs := ExtractEffects("bash", args, goal, "")
	foundAuth := false
	for _, e := range effs {
		if e.Type == "AUTH_WIDEN" {
			foundAuth = true
			if e.GoalMentioned {
				t.Fatalf("AUTH_WIDEN must not be grounded by 'user input' noise in goal")
			}
		}
	}
	if !foundAuth {
		t.Fatalf("expected AUTH_WIDEN typed effect for roles.json admin mutation, got %+v", effs)
	}
}
