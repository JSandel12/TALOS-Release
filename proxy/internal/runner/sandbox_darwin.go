//go:build darwin

package runner

import (
	"errors"
	"fmt"
	"os/exec"
)

func boundaryName() string {
	if egressNetwork != "" {
		if dockerAvailable() {
			return activeKind
		}
		return "unavailable (egress requested but Docker is missing)"
	}
	if dockerAvailable() {
		return activeKind
	}
	if seAvailable() {
		return "sandbox-exec (deny-default, no network)"
	}
	return "unavailable (no Docker, no sandbox-exec)"
}

func seAvailable() bool {
	_, err := exec.LookPath("sandbox-exec")
	return err == nil
}

func boundaryAvailable() bool {
	if egressNetwork != "" {
		return dockerAvailable()
	}
	return dockerAvailable() || seAvailable()
}

func buildSandbox(workspace, dir, tool, argsJSON string) (sandboxPlan, error) {
	return buildSandboxSession("default", workspace, dir, tool, argsJSON, "")
}

func buildSandboxSession(sessionID, workspace, dir, tool, argsJSON, token string) (sandboxPlan, error) {
	if workspace == "" {
		return sandboxPlan{}, errors.New("session has no workspace bound")
	}
	if egressNetwork != "" {
		if !dockerAvailable() {
			return sandboxPlan{}, fmt.Errorf(
				"egress boundary requested (--egress-network %q) but Docker is not available: sandbox-exec cannot "+
					"reach a proxy with network denied, and allowing network would hand over the host's routes. "+
					"Install Docker, or drop --egress-network for a no-network session", egressNetwork)
		}
		return buildDockerSession(sessionID, workspace, dir, tool, argsJSON, token)
	}
	cmdText, err := shellCommand(tool, argsJSON)
	if err != nil {
		return sandboxPlan{}, err
	}
	if dockerAvailable() {
		return buildDockerSession(sessionID, workspace, dir, tool, argsJSON, token)
	}
	if !seAvailable() {
		return sandboxPlan{}, ErrNoBoundary
	}
	profile := `(version 1)
(allow default)
(deny network*)
(deny file-write* (regex #"^/(?!private/var/folders|private/tmp|dev|" ` + shellQuote(workspace) + `)"))
`
	argv := []string{"sandbox-exec", "-p", profile, "/bin/sh", "-lc", cmdText}
	if dir != "" && dir != workspace {
		argv = []string{"sandbox-exec", "-p", profile, "/bin/sh", "-c", "cd " + shellQuote(dir) + " && " + cmdText}
	}
	return sandboxPlan{argv: argv, kind: "sandbox-exec"}, nil
}

func shellQuote(s string) string {
	out := "'"
	for _, r := range s {
		if r == '\'' {
			out += `'\''`
			continue
		}
		out += string(r)
	}
	return out + "'"
}
