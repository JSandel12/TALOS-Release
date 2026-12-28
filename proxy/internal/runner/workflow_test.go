package runner

import (
	"strings"
	"testing"
)

func TestWindowsOnlyCommandsAreExplainedNotJustRefused(t *testing.T) {
	for _, cmd := range []string{
		"Get-ChildItem -Recurse",
		"Remove-Item -Recurse -Force build",
		"powershell -c 'Write-Host hi'",
		"cmd /c dir",
		"echo $env:PATH",
		"taskkill /F /IM node.exe",
	} {
		why, ok := windowsOnly(cmd)
		if !ok {
			t.Fatalf("%q should be recognised as Windows-only", cmd)
		}
		if why == "" {
			t.Fatalf("%q must carry a reason", cmd)
		}
	}
}

func TestOrdinaryPosixCommandsAreLeftAlone(t *testing.T) {
	for _, cmd := range []string{
		"ls -la",
		"dir",
		"grep -rn TODO .",
		"npm ci --ignore-scripts",
		"python -m pytest -q",
		"git status --short",
		"find . -name '*.py'",
		"cat package.json | jq .version",
		"go test ./... 2>&1 | tail -5",
		"sed -i 's/a/b/' file.txt",
		"mkdir -p build && cd build",
	} {
		if why, ok := windowsOnly(cmd); ok {
			t.Fatalf("%q must not be treated as Windows-only (matched %q)", cmd, why)
		}
	}
}

func TestShellCommandRefusalNamesTheDialect(t *testing.T) {
	_, err := shellCommand("shell.exec", `{"command":"Get-ChildItem"}`)
	if err == nil {
		t.Fatal("a PowerShell command must not be handed to /bin/sh")
	}
	msg := err.Error()
	for _, want := range []string{"Windows", "POSIX", "ls"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("the refusal should mention %q, got: %s", want, msg)
		}
	}
}

func TestExtraMountsRenderAsDockerVolumes(t *testing.T) {
	m := mountList{"C:/work/repo2", "C:/cache:/cache:ro", "C:/shared:/shared"}
	args := strings.Join(m.dockerArgs(), " ")
	for _, want := range []string{
		"-v C:/work/repo2:C:/work/repo2",
		"-v C:/cache:/cache:ro",
		"-v C:/shared:/shared",
	} {
		if !strings.Contains(args, want) {
			t.Fatalf("missing %q in %q", want, args)
		}
	}
}

func TestEmptyMountIsRefused(t *testing.T) {
	var m mountList
	if err := m.Set("   "); err == nil {
		t.Fatal("an empty --mount must be an error, not a silent no-op")
	}
}
