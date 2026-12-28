//go:build linux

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
	if bwrapAvailable() {
		return "bubblewrap (read-only /, rw workspace, no network)"
	}
	return "unavailable (no bwrap, no Docker)"
}

func bwrapAvailable() bool {
	_, err := exec.LookPath("bwrap")
	return err == nil
}

func boundaryAvailable() bool {
	if egressNetwork != "" {
		return dockerAvailable()
	}
	return bwrapAvailable() || dockerAvailable()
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
				"egress boundary requested (--egress-network %q) but Docker is not available: "+
					"bubblewrap cannot reach a proxy inside --unshare-net, so there is no safe way to give this "+
					"session egress. Install Docker, or drop --egress-network for a no-network session",
				egressNetwork)
		}
		return buildDockerSession(sessionID, workspace, dir, tool, argsJSON, token)
	}
	cmdText, err := shellCommand(tool, argsJSON)
	if err != nil {
		return sandboxPlan{}, err
	}
	if !bwrapAvailable() {
		if dockerAvailable() {

			return buildDockerSession(sessionID, workspace, dir, tool, argsJSON, token)
		}
		return sandboxPlan{}, ErrNoBoundary
	}
	argv := []string{
		"bwrap",
		"--ro-bind", "/", "/",
		"--bind", workspace, workspace,
		"--dev", "/dev",
		"--proc", "/proc",
		"--unshare-net",
		"--unshare-pid",
		"--die-with-parent",
		"--chdir", dir,
		"--",
		"/bin/sh", "-lc", cmdText,
	}
	return sandboxPlan{argv: argv, kind: "bwrap"}, nil
}
