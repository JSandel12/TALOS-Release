// Package runner executes Plane B commands inside isolated ephemeral Docker containers with read-only VFS locks.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"sync"
	"time"
)

var ErrNoBoundary = errors.New(`no execution boundary available: install Docker (--network none or the --internal ` +
	`egress network), or on Linux install bubblewrap (bwrap)`)

type runResult struct {
	Stdout, Stderr string

	NewFiles []string
}

type sandboxPlan struct {
	argv  []string
	stdin []byte
	kind  string

	workspace string
	container string
}

func (p sandboxPlan) String() string {
	if p.kind == "" {
		return strings.Join(p.argv, " ")
	}
	return p.kind + ": " + strings.Join(p.argv, " ")
}

func (p sandboxPlan) run(ctx context.Context) (runResult, int, error) {
	cmd := exec.CommandContext(ctx, p.argv[0], p.argv[1:]...)
	if p.stdin != nil {
		cmd.Stdin = bytes.NewReader(p.stdin)
	}
	var so, se bytes.Buffer
	cmd.Stdout, cmd.Stderr = &so, &se
	started := time.Now().Add(-2 * time.Second)
	err := cmd.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
		err = nil
	}
	res := runResult{Stdout: so.String(), Stderr: se.String()}
	if p.scannable() {

		res.NewFiles = newWorkspaceFiles(p.container, p.workspace, started)
	}
	return res, code, err
}

var (
	containers   = map[string]string{}
	containersMu sync.Mutex
	nameRe       = regexp.MustCompile(`[^a-zA-Z0-9_.-]+`)
	activeKind   = "none"
)

func containerName(sessionID string) string {
	return "talos-" + nameRe.ReplaceAllString(sessionID, "-")
}

func proxyEnv(token string) []string {
	if egressNetwork == "" || egressProxy == "" {
		return nil
	}
	u := fmt.Sprintf("http://talos:%s@%s", token, egressProxy)
	env := []string{}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy", "ALL_PROXY", "all_proxy"} {
		env = append(env, "-e", k+"="+u)
	}

	return append(env, "-e", "NO_PROXY=localhost,127.0.0.1,::1", "-e", "no_proxy=localhost,127.0.0.1,::1")
}

func caEnv() []string {
	if caFile == "" {
		return nil
	}
	env := []string{}
	for _, k := range []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
		"GIT_SSL_CAINFO", "PIP_CERT"} {
		env = append(env, "-e", k+"=/talos-ca/ca.crt")
	}
	return append(env, "-v", caFile+":/talos-ca/ca.crt:ro")
}

func ensureContainer(sessionID, workspace, image, token string) (string, error) {
	if workspace == "" {
		return "", errors.New("session has no workspace bound")
	}
	name := containerName(sessionID)
	containersMu.Lock()
	defer containersMu.Unlock()
	if _, ok := containers[name]; ok {
		if exec.Command("docker", "start", name).Run() == nil {
			return name, nil
		}
	}
	_ = exec.Command("docker", "rm", "-f", name).Run()
	args := []string{"create", "--name", name, "-v", workspace + ":/workspace", "-w", "/workspace"}
	args = append(args, extraMounts.dockerArgs()...)
	if egressNetwork != "" {
		args = append(args, "--network", egressNetwork)
		args = append(args, proxyEnv(token)...)
		args = append(args, caEnv()...)
		activeKind = "docker+egress"
	} else {
		args = append(args, "--network", "none")
		activeKind = "docker+none"
	}
	args = append(args, hardeningArgs()...)
	args = append(args, homeEnv()...)
	args = append(args, image, "sleep", "infinity")
	out, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("docker create: %v: %s", err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("docker", "start", name).CombinedOutput(); err != nil {
		return "", fmt.Errorf("docker start: %v: %s", err, strings.TrimSpace(string(out)))
	}
	containers[name] = workspace

	if err := attestBoundary(token, name); err != nil {
		_ = exec.Command("docker", "rm", "-f", name).Run()
		delete(containers, name)
		return "", fmt.Errorf("boundary attestation failed (the session may not egress): %w", err)
	}
	return name, nil
}

func buildDockerSession(sessionID, workspace, dir, tool, argsJSON, token string) (sandboxPlan, error) {
	cmdText, err := shellCommand(tool, argsJSON)
	if err != nil {
		return sandboxPlan{}, err
	}
	if !dockerAvailable() {
		return sandboxPlan{}, ErrNoBoundary
	}
	img := sandboxImage
	if img == "" {
		img = "alpine:3.20"
	}
	name, err := ensureContainer(sessionID, workspace, img, token)
	if err != nil {
		return sandboxPlan{}, err
	}
	argv := []string{"docker", "exec", "-i", name, "/bin/sh", "-lc", cmdText}
	if dir != "" && dir != workspace {
		argv = []string{"docker", "exec", "-i", "-w", dir, name, "/bin/sh", "-lc", cmdText}
	}
	return sandboxPlan{argv: argv, kind: activeKind}, nil
}

func cleanupContainers() {
	containersMu.Lock()
	defer containersMu.Unlock()
	for name := range containers {
		_ = exec.Command("docker", "rm", "-f", name).Run()
		delete(containers, name)
	}
}

func dockerAvailable() bool {
	if _, err := exec.LookPath("docker"); err != nil {
		return false
	}
	return exec.Command("docker", "info").Run() == nil
}
