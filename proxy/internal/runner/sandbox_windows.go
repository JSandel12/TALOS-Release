//go:build windows

package runner

func boundaryName() string { return activeKind }

func buildSandbox(workspace, dir, tool, argsJSON string) (sandboxPlan, error) {
	return buildSandboxSession("default", workspace, dir, tool, argsJSON, "")
}

func buildSandboxSession(sessionID, workspace, dir, tool, argsJSON, token string) (sandboxPlan, error) {
	return buildDockerSession(sessionID, workspace, dir, tool, argsJSON, token)
}

func boundaryAvailable() bool { return dockerAvailable() }
