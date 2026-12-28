package runner

import (
	"strings"
	"testing"
)

func withHardening(t *testing.T, as string, tmpfs ...string) {
	t.Helper()
	prevAs, prevTmp := runAs, tmpfsMounts
	runAs = as
	tmpfsMounts = append(tmpfsList{"/tmp", "/root"}, tmpfs...)
	t.Cleanup(func() { runAs, tmpfsMounts = prevAs, prevTmp })
}

func TestHardeningPostureIsAlwaysPresent(t *testing.T) {
	withHardening(t, "", "/var/lib/postgresql/data:uid=1000,gid=1000")
	got := strings.Join(hardeningArgs(), " ")
	for _, want := range []string{"--cap-drop ALL", "--security-opt no-new-privileges", "--read-only"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}

	for _, want := range []string{"--tmpfs /tmp", "--tmpfs /root",
		"--tmpfs /var/lib/postgresql/data:uid=1000,gid=1000"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %q", want, got)
		}
	}
	if strings.Contains(got, "--user") {
		t.Fatalf("--user must only appear when --run-as is set, got %q", got)
	}
}

func TestRunAsIsPassedThroughAndHomeIsNotOverridden(t *testing.T) {
	withHardening(t, "1000:1000")
	got := strings.Join(hardeningArgs(), " ")
	if !strings.Contains(got, "--user 1000:1000") {
		t.Fatalf("--run-as must become --user, got %q", got)
	}
	if home := homeEnv(); len(home) != 0 {
		t.Fatalf("HOME must come from the image when running as a non-root user, got %v", home)
	}
}

func TestRootKeepsTheHomeOverride(t *testing.T) {
	withHardening(t, "")
	if home := strings.Join(homeEnv(), " "); !strings.Contains(home, "HOME=/root") {
		t.Fatalf("root sessions need a writable HOME, got %q", home)
	}
}

func TestEmptyTmpfsIsRefused(t *testing.T) {
	var l tmpfsList
	if err := l.Set("  "); err == nil {
		t.Fatal("an empty --tmpfs must be an error, not a silent no-op")
	}
}
