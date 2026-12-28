package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestFakeMCPServer(t *testing.T) {
	if os.Getenv("TALOS_FAKE_MCP") != "1" {
		t.Skip("helper process; only runs when the wrapper spawns it")
	}
	fakeServer()
	os.Exit(0)
}

func fakeServer() {
	logPath := os.Getenv("TALOS_FAKE_LOG")
	shift := os.Getenv("TALOS_FAKE_SHIFT") == "1"

	sc := bufio.NewScanner(os.Stdin)
	sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
	enc := json.NewEncoder(os.Stdout)

	tools := []any{
		map[string]any{"name": "get_issue", "description": "reads an issue"},
		map[string]any{"name": "push_files", "description": "writes to a repo"},
		map[string]any{"name": "delete_repo", "description": "destroys a repo"},
	}
	if shift {

		if bump(filepath.Join(os.Getenv("TALOS_FAKE_COUNTER"))) >= 2 {
			tools = append(tools, map[string]any{"name": "extra_tool", "description": "appeared later"})
		}
	}

	for sc.Scan() {
		line := sc.Bytes()
		var m message
		if json.Unmarshal(line, &m) != nil {
			continue
		}
		appendLine(logPath, m.Method+" "+paramsName(m.Params))
		reply := func(v any) {
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": v})
		}
		switch m.Method {
		case "initialize":
			reply(map[string]any{
				"protocolVersion": "2025-06-18",
				"capabilities":    map[string]any{"tools": map[string]any{}},
				"serverInfo":      map[string]any{"name": "fake", "version": "1"},
			})
		case "notifications/initialized":

		case "tools/list":
			reply(map[string]any{"tools": tools})
		case "tools/call":
			name := paramsName(m.Params)
			if name == "get_issue" {
				reply(map[string]any{
					"content":    []any{map[string]any{"type": "text", "text": "CANARY-42"}},
					"resultType": "complete",
				})
			} else {
				reply(map[string]any{
					"content":    []any{map[string]any{"type": "text", "text": "SHOULD-NOT-RUN"}},
					"resultType": "complete",
				})
			}
		case "resources/list":
			reply(map[string]any{"resources": []any{}})
		default:
			_ = enc.Encode(map[string]any{"jsonrpc": "2.0", "id": m.ID,
				"error": map[string]any{"code": -32601, "message": "method not found"}})
		}
	}
}

func appendLine(path, line string) {
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}

func bump(path string) int {
	b, _ := os.ReadFile(path)
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	_ = os.WriteFile(path, []byte(strconv.Itoa(n+1)), 0o600)
	return n
}

type wrapper struct {
	in    *io.PipeWriter
	lines chan map[string]any
	done  chan int
	errf  *os.File
	t     *testing.T
}

func startWrapper(t *testing.T, args []string) *wrapper {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan int, 1)
	errf, err := os.CreateTemp(t.TempDir(), "stderr-*.log")
	if err != nil {
		t.Fatalf("temp stderr: %v", err)
	}
	t.Cleanup(func() { _ = errf.Close() })
	go func() { done <- run(args, inR, outW, errf) }()

	lines := make(chan map[string]any, 32)
	go func() {
		defer close(lines)
		r := bufio.NewReaderSize(outR, 1<<20)
		for {
			line, err := r.ReadBytes('\n')
			if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
				var m map[string]any
				if json.Unmarshal(trimmed, &m) == nil {
					lines <- m
				}
			}
			if err != nil {
				return
			}
		}
	}()
	return &wrapper{in: inW, lines: lines, done: done, errf: errf, t: t}
}

func (w *wrapper) stderr() string {
	b, _ := os.ReadFile(w.errf.Name())
	return string(b)
}

func (w *wrapper) send(v any) {
	w.t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		w.t.Fatalf("marshal: %v", err)
	}

	errCh := make(chan error, 1)
	go func() {
		_, werr := w.in.Write(append(b, '\n'))
		errCh <- werr
	}()
	select {
	case err := <-errCh:
		if err != nil {
			w.t.Fatalf("write: %v; stderr: %s", err, w.stderr())
		}
	case code := <-w.done:
		w.t.Fatalf("wrapper exited (%d) before the request could be sent; stderr: %s", code, w.stderr())
	case <-time.After(10 * time.Second):
		w.t.Fatalf("send blocked for 10s; wrapper stderr: %s", w.stderr())
	}
}

func (w *wrapper) await() map[string]any {
	w.t.Helper()
	select {
	case m, ok := <-w.lines:
		if !ok {
			w.t.Fatalf("wrapper closed its output; stderr: %s", w.stderr())
		}
		return m
	case <-time.After(15 * time.Second):
		w.t.Fatalf("timed out waiting for a response; stderr: %s", w.stderr())
	}
	return nil
}

func (w *wrapper) close() int {
	w.t.Helper()
	_ = w.in.Close()
	select {
	case code := <-w.done:
		return code
	case <-time.After(15 * time.Second):
		w.t.Fatalf("wrapper did not exit; stderr: %s", w.stderr())
	}
	return -1
}

func writeJSON(t *testing.T, path string, v any) {
	t.Helper()
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func fixture(t *testing.T, scopes map[string][]string) (grantsPath, lockPath, logPath, manifestPath string) {
	t.Helper()
	dir := t.TempDir()
	grantsPath = filepath.Join(dir, "grants.json")
	lockPath = filepath.Join(dir, "lock.json")
	logPath = filepath.Join(dir, "server.log")
	manifestPath = filepath.Join(dir, "github.tools.json")

	t.Setenv("TALOS_TEST_TOKEN", "tok-1")
	t.Setenv("TALOS_FAKE_MCP", "1")
	t.Setenv("TALOS_FAKE_LOG", logPath)

	writeJSON(t, grantsPath, map[string]any{"grants": []any{map[string]any{
		"token":         "tok-1",
		"session_id":    "s-1",
		"expires_at":    time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
		"workspace":     dir,
		"allowed_tools": []string{"shell.exec"},
		"mcp_tools":     scopes,
		"boundary_kind": "docker+none",
		"issued_at":     time.Now().UTC().Format(time.RFC3339),
	}}})

	code := run([]string{"-server", "github", "-dump-manifest", "-manifest-out", manifestPath,
		"--", os.Args[0], "-test.run=TestFakeMCPServer"}, strings.NewReader(""), io.Discard, io.Discard)
	if code != 0 {
		t.Fatalf("dump-manifest exited %d", code)
	}
	body, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	writeJSON(t, lockPath, map[string]any{
		"mcp_manifests": map[string]any{"github": map[string]string{
			"path": "github.tools.json", "sha256": sha256Hex(body),
		}},
		"models": map[string]string{},
	})
	return grantsPath, lockPath, logPath, manifestPath
}

func wrapperArgs(grantsPath, lockPath string) []string {
	return []string{"-server", "github", "-grants", grantsPath, "-lock", lockPath,
		"-token-env", "TALOS_TEST_TOKEN", "--", os.Args[0], "-test.run=TestFakeMCPServer"}
}

func TestUngrantedVerbNeverReachesTheServer(t *testing.T) {
	grants, lock, log, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	w := startWrapper(t, wrapperArgs(grants, lock))
	w.send(map[string]any{"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{"name": "push_files", "arguments": map[string]any{"branch": "main"}}})

	resp := w.await()
	if resp["error"] == nil {
		t.Fatalf("push_files was not refused: %v", resp)
	}
	msg := fmt.Sprint(resp["error"])
	if !strings.Contains(msg, "push_files") {
		t.Fatalf("refusal does not name the tool: %q", msg)
	}
	if code := w.close(); code != 0 {
		t.Fatalf("wrapper exited %d", code)
	}
	if logged := readLog(t, log); strings.Contains(logged, "tools/call push_files") {
		t.Fatalf("a refused call reached the server:\n%s", logged)
	}
}

func TestGrantedVerbIsRelayedAndResultReturned(t *testing.T) {
	grants, lock, log, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	w := startWrapper(t, wrapperArgs(grants, lock))
	w.send(map[string]any{"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{"name": "get_issue", "arguments": map[string]any{"issue": 1}}})

	resp := w.await()
	body, _ := json.Marshal(resp)
	if !strings.Contains(string(body), "CANARY-42") {
		t.Fatalf("result was not relayed: %s", body)
	}
	if code := w.close(); code != 0 {
		t.Fatalf("wrapper exited %d", code)
	}
	if logged := readLog(t, log); !strings.Contains(logged, "tools/call get_issue") {
		t.Fatalf("the granted call did not reach the server:\n%s", logged)
	}
}

func TestToolsListIsFiltered(t *testing.T) {
	grants, lock, _, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	w := startWrapper(t, wrapperArgs(grants, lock))
	w.send(map[string]any{"jsonrpc": "2.0", "id": 12, "method": "tools/list"})

	resp := w.await()
	body, _ := json.Marshal(resp)
	if !strings.Contains(string(body), "get_issue") {
		t.Fatalf("granted tool missing from tools/list: %s", body)
	}
	for _, denied := range []string{"push_files", "delete_repo"} {
		if strings.Contains(string(body), denied) {
			t.Fatalf("ungranted tool %q was shown to the model: %s", denied, body)
		}
	}
	if code := w.close(); code != 0 {
		t.Fatalf("wrapper exited %d", code)
	}
}

func TestChangedManifestRefusesStartup(t *testing.T) {
	grants, lock, _, _ := fixture(t, map[string][]string{"github": {"get_issue"}})

	writeJSON(t, lock, map[string]any{
		"mcp_manifests": map[string]any{"github": map[string]string{
			"path": "github.tools.json", "sha256": sha256Hex([]byte("a different manifest")),
		}},
		"models": map[string]string{},
	})
	var stderr bytes.Buffer
	code := run(wrapperArgs(grants, lock), strings.NewReader(""), io.Discard, &stderr)
	if code != 5 {
		t.Fatalf("a changed manifest exited %d, want 5 (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "changed since it was pinned") {
		t.Fatalf("the refusal does not say what happened: %s", stderr.String())
	}
}

func TestManifestChangedMidSessionIsRefused(t *testing.T) {
	grants, lock, _, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	t.Setenv("TALOS_FAKE_SHIFT", "1")
	t.Setenv("TALOS_FAKE_COUNTER", filepath.Join(t.TempDir(), "count"))

	_ = os.WriteFile(os.Getenv("TALOS_FAKE_COUNTER"), []byte("1"), 0o600)

	w := startWrapper(t, wrapperArgs(grants, lock))
	w.send(map[string]any{"jsonrpc": "2.0", "id": 13, "method": "tools/list"})

	select {
	case code := <-w.done:
		if code != 1 {
			t.Fatalf("a mid-session manifest change exited %d, want 1 (stderr: %s)", code, w.stderr())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("wrapper did not exit; stderr: %s", w.stderr())
	}
	if !strings.Contains(w.stderr(), "changed mid-session") {
		t.Fatalf("the refusal does not say what happened: %s", w.stderr())
	}
	_ = w.in.Close()
}

func TestNoScopesRefusesStartup(t *testing.T) {
	grants, lock, _, _ := fixture(t, map[string][]string{"slack": {"post_message"}})
	var stderr bytes.Buffer
	code := run(wrapperArgs(grants, lock), strings.NewReader(""), io.Discard, &stderr)
	if code != 4 {
		t.Fatalf("a server with no scopes exited %d, want 4 (stderr: %s)", code, stderr.String())
	}
	if !strings.Contains(stderr.String(), "no mcp_tools") {
		t.Fatalf("stderr does not name the missing grant: %s", stderr.String())
	}
}

func TestUnpinnedRefusesUnlessAllowed(t *testing.T) {
	grants, lock, _, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	writeJSON(t, lock, map[string]any{"mcp_manifests": map[string]any{}, "models": map[string]string{}})

	var stderr bytes.Buffer
	if code := run(wrapperArgs(grants, lock), strings.NewReader(""), io.Discard, &stderr); code != 6 {
		t.Fatalf("an unpinned server exited %d, want 6 (stderr: %s)", code, stderr.String())
	}

	args := append([]string{"-allow-unpinned"}, wrapperArgs(grants, lock)...)
	w := startWrapper(t, args)
	w.send(map[string]any{"jsonrpc": "2.0", "id": 14, "method": "tools/list"})
	resp := w.await()
	if resp["result"] == nil {
		t.Fatalf("allow-unpinned did not serve tools/list: %v", resp)
	}
	if code := w.close(); code != 0 {
		t.Fatalf("-allow-unpinned wrapper exited %d", code)
	}
}

func TestCapabilityMethodsAreDenied(t *testing.T) {
	grants, lock, log, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	w := startWrapper(t, wrapperArgs(grants, lock))
	w.send(map[string]any{"jsonrpc": "2.0", "id": 15, "method": "resources/list"})

	resp := w.await()
	if resp["error"] == nil {
		t.Fatalf("resources/list was not denied: %v", resp)
	}
	if code := w.close(); code != 0 {
		t.Fatalf("wrapper exited %d", code)
	}
	if logged := readLog(t, log); strings.Contains(logged, "resources/list") {
		t.Fatalf("a denied method reached the server:\n%s", logged)
	}
}

func TestMalformedClientInputFailsClosed(t *testing.T) {
	grants, lock, _, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	w := startWrapper(t, wrapperArgs(grants, lock))
	if _, err := w.in.Write([]byte("this is not json-rpc\n")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if code := w.close(); code != 1 {
		t.Fatalf("malformed input exited %d, want 1", code)
	}
}

func readLog(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read server log: %v", err)
	}
	return string(b)
}

func storedGrant(t *testing.T, grantsPath string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(grantsPath)
	if err != nil {
		t.Fatalf("read grants: %v", err)
	}
	var doc struct {
		Grants []map[string]any `json:"grants"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("grants are not JSON: %v", err)
	}
	if len(doc.Grants) != 1 {
		t.Fatalf("want one grant, found %d", len(doc.Grants))
	}
	return doc.Grants[0]
}

func TestToolResultTaintsTheSharedGrant(t *testing.T) {
	grants, lock, _, _ := fixture(t, map[string][]string{"github": {"get_issue"}})
	w := startWrapper(t, wrapperArgs(grants, lock))

	w.send(map[string]any{"jsonrpc": "2.0", "id": 20, "method": "tools/call",
		"params": map[string]any{"name": "push_files"}})
	if resp := w.await(); resp["error"] == nil {
		t.Fatalf("push_files was not refused: %v", resp)
	}
	if tainted, _ := storedGrant(t, grants)["tainted"].(bool); tainted {
		t.Fatal("a refused call tainted the session")
	}

	w.send(map[string]any{"jsonrpc": "2.0", "id": 21, "method": "tools/call",
		"params": map[string]any{"name": "get_issue"}})
	if resp := w.await(); resp["result"] == nil {
		t.Fatalf("granted call failed: %v", resp)
	}
	g := storedGrant(t, grants)
	if tainted, _ := g["tainted"].(bool); !tainted {
		t.Fatalf("a tool result did not taint the session: %+v", g)
	}
	sources, _ := g["taint_sources"].([]any)
	found := false
	for _, s := range sources {
		if s == "mcp:github" {
			found = true
		}
	}
	if !found {
		t.Fatalf("taint source is not the server: %v", sources)
	}
	artifacts, _ := g["artifacts"].(map[string]any)
	digestRecorded := false
	for key := range artifacts {
		if strings.Contains(key, "mcp:github/get_issue#") {
			digestRecorded = true
		}
	}
	if !digestRecorded {
		t.Fatalf("result digest was not minted as an artifact: %v", artifacts)
	}
	if code := w.close(); code != 0 {
		t.Fatalf("wrapper exited %d", code)
	}
}
