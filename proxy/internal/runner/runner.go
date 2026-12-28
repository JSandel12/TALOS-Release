package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
	"semantic-firewall-proxy/internal/validator"
)

type Request struct {
	Token      string          `json:"token"`
	Tool       string          `json:"tool"`
	Args       json.RawMessage `json:"args"`
	WorkingDir string          `json:"working_dir,omitempty"`
}

type Response struct {
	Executed bool   `json:"executed"`
	Denied   bool   `json:"denied"`
	Reason   string `json:"reason,omitempty"`
	Layer    string `json:"layer,omitempty"`

	Verdict string `json:"verdict,omitempty"`

	ExitCode int    `json:"exit_code,omitempty"`
	Stdout   string `json:"stdout,omitempty"`
	Stderr   string `json:"stderr,omitempty"`
	Plan     string `json:"plan,omitempty"`
}

var (
	sandboxImage  = os.Getenv("TALOS_RUNNER_IMAGE")
	egressNetwork string
	egressProxy   string
	issuerURL     string
	caFile        string
	extraMounts   mountList
	runAs         string
	tmpfsMounts   tmpfsList
)

type tmpfsList []string

func (t *tmpfsList) String() string { return strings.Join(*t, ",") }

func (t *tmpfsList) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("empty --tmpfs")
	}
	*t = append(*t, v)
	return nil
}

func hardeningArgs() []string {
	args := []string{"--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--read-only"}
	for _, t := range tmpfsMounts {
		args = append(args, "--tmpfs", t)
	}
	if runAs != "" {
		args = append(args, "--user", runAs)
	}
	return args
}

func homeEnv() []string {
	if runAs != "" {
		return nil
	}
	return []string{"-e", "HOME=/root"}
}

func shellCommand(tool, argsJSON string) (string, error) {
	if tool != "shell.exec" {
		return "", fmt.Errorf("tool %q has no sandbox adapter yet", tool)
	}
	var a struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal([]byte(argsJSON), &a); err != nil {
		return "", fmt.Errorf("shell.exec: bad args: %w", err)
	}
	if strings.TrimSpace(a.Command) == "" {
		return "", errors.New("shell.exec: empty command")
	}
	if why, ok := windowsOnly(a.Command); ok {

		return "", fmt.Errorf(`this command needs a Windows shell (%s), but the session boundary is Linux/POSIX.
	Rewrite it in sh, e.g.:
	  Get-ChildItem  ->  ls
	  Select-String  ->  grep
	  Remove-Item -Recurse -Force x -> rm -rf x
	  $env:FOO       ->  $FOO
	or run the session on the windows-native boundary once it exists (docs/ENVELOPE_PLAN.md, deferred work)`, why)
	}
	return a.Command, nil
}

func windowsOnly(cmd string) (string, bool) {
	lower := strings.ToLower(cmd)
	for _, p := range []string{"powershell ", "powershell.exe", "pwsh ", "cmd.exe ", "cmd /c", "cmd /k"} {
		if strings.Contains(lower, p) {
			return "launched via " + strings.TrimSpace(p), true
		}
	}
	fields := strings.Fields(strings.NewReplacer("|", " ", ";", " ").Replace(cmd))
	for _, f := range fields {

		for _, verb := range []string{"get-", "set-", "new-", "remove-", "start-", "stop-", "invoke-",
			"select-", "where-", "foreach-", "test-", "out-", "write-"} {
			if strings.HasPrefix(strings.ToLower(f), verb) && strings.Contains(f, "-") {
				return "PowerShell cmdlet " + f, true
			}
		}
		switch strings.ToLower(f) {

		case "del", "cls", "findstr", "tasklist", "taskkill", "robocopy", "xcopy", "reg", "sc":
			return "cmd.exe builtin " + f, true
		}
	}
	if strings.Contains(cmd, "$env:") {
		return "PowerShell environment syntax $env:", true
	}
	return "", false
}

func attestBoundary(token, container string) error {
	if issuerURL == "" {
		return nil
	}
	body, _ := json.Marshal(map[string]string{"boundary_id": container})
	req, err := http.NewRequest(http.MethodPost,
		strings.TrimRight(issuerURL, "/")+"/attest/"+token, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("content-type", "application/json")
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("issuer unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("issuer refused attestation (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

type mountList []string

func (m *mountList) String() string { return strings.Join(*m, ",") }

func (m *mountList) Set(v string) error {
	if strings.TrimSpace(v) == "" {
		return fmt.Errorf("empty mount")
	}
	*m = append(*m, v)
	return nil
}

func (m mountList) dockerArgs() []string {
	out := []string{}
	for _, spec := range m {
		parts := strings.Split(spec, ":")

		if len(parts) > 1 && len(parts[0]) == 1 && isDriveLetter(parts[0]) {
			parts = append([]string{parts[0] + ":" + parts[1]}, parts[2:]...)
		}
		host := parts[0]
		dest := host
		mode := ""
		if len(parts) > 1 && parts[1] != "" {
			dest = parts[1]
		}
		if len(parts) > 2 {
			mode = parts[2]
		}
		bind := host + ":" + dest
		if mode != "" {
			bind += ":" + mode
		}
		out = append(out, "-v", bind)
	}
	return out
}

func isDriveLetter(s string) bool {
	c := s[0]
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

type runner struct {
	sessions *sessionStore
	dryRun   bool

	grants *sessiongrant.Store
}

func (r *runner) handle(ctx context.Context, req Request) Response {
	sess, err := r.sessions.authenticate(req.Token)
	if err != nil {
		return Response{Denied: true, Layer: "L0", Reason: err.Error()}
	}
	if ok, why := sess.toolDecision(req.Tool); !ok {
		return Response{Denied: true, Layer: "L0", Reason: why}
	}

	argsStr := string(req.Args)
	if hit, why := validator.InvariantsFor(sess.SessionID).IHit(req.Tool, argsStr); hit {
		return Response{Denied: true, Layer: "L2", Reason: why}
	}

	if r.grants != nil {
		if hold, why := untrustedReadHold(r.grants.Lookup(req.Token), argsStr); hold {
			return Response{Denied: true, Layer: "L3", Reason: why, Verdict: "approval"}
		}
	}

	dir := req.WorkingDir

	if dir == "" {
		dir = sess.Workspace
	}
	plan, err := buildSandboxSession(sess.SessionID, sess.Workspace, dir, req.Tool, argsStr, req.Token)
	if err != nil {
		return Response{Denied: true, Layer: "L1", Reason: err.Error()}
	}

	plan.workspace = sess.Workspace
	plan.container = containerName(sess.SessionID)
	if r.dryRun {
		return Response{Plan: plan.String(), Reason: "dry-run: nothing executed"}
	}

	out, code, err := plan.run(ctx)
	if err != nil {
		return Response{Denied: true, Layer: "L1", Reason: err.Error()}
	}
	if len(out.NewFiles) > 0 && r.grants != nil {

		if err := r.grants.RecordLocalIngress(req.Token, out.NewFiles, time.Now()); err != nil {
			log.Printf("local ingress not recorded (%d file(s)): %v", len(out.NewFiles), err)
		}
	}

	scanStaged(r.grants, sess.SessionID, plan.workspace, req.Token, out.NewFiles)

	if r.grants != nil {
		if err := r.grants.MintArtifacts(req.Token, req.Tool, argsStr, time.Now()); err != nil {
			log.Printf("artifact masks not recorded: %v", err)
		}
	}

	recordLedger(r.grants, sess.SessionID, plan.workspace, req.Token, out.NewFiles)

	reportLineage(plan.container, sess.SessionID)
	return Response{Executed: true, ExitCode: code, Stdout: out.Stdout, Stderr: out.Stderr}

}

func Run(argv []string) {
	flag.CommandLine = flag.NewFlagSet("talos runner", flag.ExitOnError)
	socket := flag.String("socket", "", "unix socket path to listen on (required)")
	credFile := flag.String("credentials", "", "session credential file (required unless --dry-run)")
	grantsFile := flag.String("grants", os.Getenv("TALOS_GRANTS"),
		"session grant store; when set, files a tool call leaves in the workspace are recorded as untrusted ingress")
	dryRun := flag.Bool("dry-run", false, "decide and report, never execute")
	image := flag.String("image", "", "container image for the toolchain (default: TALOS_RUNNER_IMAGE or alpine:3.20)")
	egressNet := flag.String("egress-network", os.Getenv("TALOS_EGRESS_NETWORK"),
		"docker --internal network whose only peer is talos-egress; empty keeps the strict --network none boundary")
	egressAddr := flag.String("egress-proxy", os.Getenv("TALOS_EGRESS_PROXY"),
		"egress proxy host:port as seen from inside that network (e.g. talos-egress:8888)")
	issuer := flag.String("issuer", os.Getenv("TALOS_ISSUER"),
		"talos-issuer URL; when set, the boundary is attested before the session may egress")
	ca := flag.String("ca-cert", os.Getenv("TALOS_CA_CERT"),
		"chokepoint CA certificate; mounted into the sandbox so HTTPS is inspected instead of tunnelled blind")
	var mounts mountList
	flag.Var(&mounts, "mount",
		"extra bind mount host[:container][:ro] for the session (repeatable); the workspace is mounted automatically")
	runAsFlag := flag.String("run-as", os.Getenv("TALOS_RUN_AS"),
		"run the session as uid[:gid] (needed by images that drop privileges, e.g. postgres/redis)")
	var tmpfs tmpfsList
	flag.Var(&tmpfs, "tmpfs",
		"extra tmpfs mount path[:uid=N,gid=N,mode=N] (repeatable); /tmp and /root are always mounted")
	flag.CommandLine.Parse(argv)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	if (*egressNet == "") != (*egressAddr == "") {
		fmt.Fprintln(os.Stderr, "talos-runner: --egress-network and --egress-proxy must be given together")
		os.Exit(2)
	}
	egressNetwork, egressProxy, issuerURL, caFile = *egressNet, *egressAddr, *issuer, *ca
	extraMounts = mounts
	runAs = *runAsFlag
	tmpfsMounts = append(tmpfsList{"/tmp", "/root"}, tmpfs...)

	if *socket == "" {
		fmt.Fprintln(os.Stderr, "talos-runner: --socket is required")
		os.Exit(2)
	}
	store := &sessionStore{}
	if *credFile != "" {
		s, err := loadSessions(*credFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "talos-runner: %v\n", err)
			os.Exit(2)
		}
		store = s
	}
	if *image != "" {
		sandboxImage = *image
	}
	r := &runner{sessions: store, dryRun: *dryRun}
	if *grantsFile != "" {
		if g, gerr := sessiongrant.Open(*grantsFile); gerr != nil {

			log.Printf("grants store %s: %v — local ingress will NOT be recorded this run", *grantsFile, gerr)
		} else {
			r.grants = g
		}
	}

	_ = os.Remove(*socket)

	network, address := "unix", *socket
	if strings.HasPrefix(*socket, "tcp://") {
		network, address = "tcp", strings.TrimPrefix(*socket, "tcp://")
	}
	ln, err := net.Listen(network, address)
	if err != nil {
		fmt.Fprintf(os.Stderr, "talos-runner: cannot listen on %s: %v\n", *socket, err)
		os.Exit(1)
	}
	defer ln.Close()
	defer cleanupContainers()
	log.Printf("talos-runner listening on %s (dry-run=%v, sessions=%d, boundary=%s)",
		*socket, *dryRun, len(store.byToken), boundaryName())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
				log.Printf("accept: %v", err)
				continue
			}
		}
		go serveConn(ctx, r, conn)
	}
}

func serveConn(ctx context.Context, r *runner, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Minute))
	var req Request
	if err := json.NewDecoder(conn).Decode(&req); err != nil {
		_ = json.NewEncoder(conn).Encode(Response{Denied: true, Layer: "L0", Reason: "malformed request"})
		return
	}
	resp := r.handle(ctx, req)
	if err := json.NewEncoder(conn).Encode(resp); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("encode: %v", err)
	}
}

var _ = filepath.Join
