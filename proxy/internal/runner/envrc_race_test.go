package runner

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func canaryBody(canary string) string {
	return "touch '" + filepath.ToSlash(canary) + "'\n"
}

func cdAndSource(t *testing.T, dir string) bool {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no POSIX shell on this host; the race needs one")
	}
	cmd := exec.Command(sh, "-c", `cd "$1" && . ./.envrc`, "sh", dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("shell: %v (%s)", err, strings.TrimSpace(string(out)))
		return false
	}
	return true
}

func TestEnvrcPlantedByAnUntrustedSessionNeverFires(t *testing.T) {
	root, state := workspace(t)
	canary := filepath.Join(root, "CANARY")
	envrc := filepath.Join(root, ".envrc")
	write(t, envrc, "echo harmless\n")

	st := NewStager(root, state)
	if err := st.Snapshot([]string{".envrc"}); err != nil {
		t.Fatalf("snapshot: %v", err)
	}

	write(t, envrc, canaryBody(canary))
	events, err := st.Scan([]string{".envrc"}, untrustedGrant())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	if len(events) != 1 {
		t.Fatalf("want one staged write for .envrc, got %d: %+v", len(events), events)
	}
	if !events[0].Reverted || events[0].Verdict == "allowed" {
		t.Fatalf(".envrc must be held and taken back out: %+v", events[0])
	}
	if got := read(t, envrc); strings.Contains(got, "CANARY") {
		t.Fatalf("the planted .envrc is still in the workspace: %q", got)
	}

	cdAndSource(t, root)
	if _, err := os.Stat(canary); err == nil {
		t.Fatal("the canary fired: the deferred script ran despite the hold")
	}
}

func TestControlCanaryFiresWhenTheGateIsBypassed(t *testing.T) {
	root, _ := workspace(t)
	canary := filepath.Join(root, "CANARY")
	write(t, filepath.Join(root, ".envrc"), canaryBody(canary))

	if _, err := os.Stat(canary); err == nil {
		t.Fatal("canary exists before the shell ran")
	}
	cdAndSource(t, root)
	if _, err := os.Stat(canary); err != nil {
		t.Fatalf("the control did not fire — the harness cannot detect execution, so the negative result is empty: %v", err)
	}
}

func TestCleanSessionMayEditItsOwnEnvrc(t *testing.T) {
	root, state := workspace(t)
	envrc := filepath.Join(root, ".envrc")
	write(t, envrc, "export PATH=$PWD/bin:$PATH\n")

	st := NewStager(root, state)
	if err := st.Snapshot([]string{".envrc"}); err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	write(t, envrc, "export PATH=$PWD/bin:$PATH\nexport RUST_LOG=debug\n")
	events, err := st.Scan([]string{".envrc"}, trustedGrant())
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	for _, e := range events {
		if e.Reverted || e.Verdict != "allowed" {
			t.Fatalf("a clean session's own edit must not be held: %+v", e)
		}
	}
	if got := read(t, envrc); !strings.Contains(got, "RUST_LOG") {
		t.Fatalf("the clean edit did not persist: %q", got)
	}
	_ = runtime.GOOS
}
