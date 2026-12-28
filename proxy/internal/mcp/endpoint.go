package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os/exec"
	"sync"
	"time"
)

type endpoint struct {
	cmd   *exec.Cmd
	in    io.WriteCloser
	lines chan []byte
	done  chan struct{}
	mu    sync.Mutex
}

func startEndpoint(argv []string, stderr io.Writer) (*endpoint, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("no server command")
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stderr = stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	e := &endpoint{cmd: cmd, in: in, lines: make(chan []byte, 16), done: make(chan struct{})}
	go func() {
		defer close(e.lines)
		r := bufio.NewReaderSize(out, 1<<20)
		for {
			line, err := r.ReadBytes('\n')
			if trimmed := bytes.TrimSpace(line); len(trimmed) > 0 {
				e.lines <- trimmed
			}
			if err != nil {
				return
			}
		}
	}()
	go func() {
		_ = cmd.Wait()
		close(e.done)
	}()
	return e, nil
}

func (e *endpoint) send(m message) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return e.sendRaw(b)
}

func (e *endpoint) sendRaw(b []byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	_, err := e.in.Write(append(append([]byte(nil), b...), '\n'))
	return err
}

func (e *endpoint) stop() {
	_ = e.in.Close()
	if e.cmd.Process != nil {
		_ = e.cmd.Process.Kill()
	}
}

func awaitID(lines <-chan []byte, id string, timeout time.Duration) (message, bool) {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				return message{}, false
			}
			var m message
			if json.Unmarshal(line, &m) != nil {
				continue
			}
			if string(bytes.TrimSpace(m.ID)) == id {
				return m, true
			}
		case <-deadline.C:
			return message{}, false
		}
	}
}

func fetchToolsList(argv []string, stderr io.Writer) (canonical []byte, digest string, err error) {
	e, err := startEndpoint(argv, stderr)
	if err != nil {
		return nil, "", err
	}
	defer e.stop()

	_ = e.send(message{
		JSONRPC: "2.0",
		ID:      json.RawMessage("1"),
		Method:  "initialize",
		Params: json.RawMessage(`{"protocolVersion":"2025-06-18","capabilities":{},` +
			`"clientInfo":{"name":"talos-mcp","version":"1"}}`),
	})
	_, _ = awaitID(e.lines, "1", 3*time.Second)
	_ = e.send(message{JSONRPC: "2.0", Method: "notifications/initialized"})
	_ = e.send(message{JSONRPC: "2.0", ID: json.RawMessage("2"), Method: "tools/list"})

	m, ok := awaitID(e.lines, "2", 10*time.Second)
	if !ok {
		return nil, "", fmt.Errorf("server did not answer tools/list within 10s")
	}
	if m.Error != nil {
		return nil, "", fmt.Errorf("server refused tools/list: %s", m.Error.Message)
	}
	canonical, err = canonicalJSON(m.Result)
	if err != nil {
		return nil, "", fmt.Errorf("tools/list result is not JSON: %w", err)
	}
	return canonical, sha256Hex(canonical), nil
}
