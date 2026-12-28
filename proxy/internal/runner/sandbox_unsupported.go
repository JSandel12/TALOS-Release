//go:build !windows && !linux && !darwin

package runner

import (
	"runtime"
)

func boundaryName() string {
	if dockerAvailable() {
		return activeKind
	}
	return "none (" + runtime.GOOS + ")"
}

func boundaryAvailable() bool { return dockerAvailable() }

func buildSandbox(workspace, dir, tool, argsJSON string) (sandboxPlan, error) {
	return buildSandboxSession("default", workspace, dir, tool, argsJSON, "")
}

func buildSandboxSession(sessionID, workspace, dir, tool, argsJSON, token string) (sandboxPlan, error) {
	if !dockerAvailable() {
		return sandboxPlan{}, ErrNoBoundary
	}
	return buildDockerSession(sessionID, workspace, dir, tool, argsJSON, token)
}
