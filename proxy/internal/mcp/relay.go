package mcp

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

var housekeeping = map[string]bool{
	"initialize":                true,
	"notifications/initialized": true,
	"notifications/cancelled":   true,
	"notifications/progress":    true,
	"server/discover":           true,
	"ping":                      true,
	"logging/setLevel":          true,
}

var deniedPrefixes = []string{
	"resources/", "prompts/", "sampling/", "elicitation/", "completion/", "roots/", "tasks/",
}

type auditLog struct {
	mu sync.Mutex
	f  *os.File
}

func openAudit(path string) (*auditLog, error) {
	if path == "" {
		return nil, nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &auditLog{f: f}, nil
}

func (a *auditLog) entry(kind string, fields map[string]any) {
	if a == nil {
		return
	}
	rec := map[string]any{"ts": time.Now().UTC().Format(time.RFC3339Nano), "event": kind}
	for k, v := range fields {
		rec[k] = v
	}
	b, err := json.Marshal(rec)
	if err != nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	_, _ = a.f.Write(append(b, '\n'))
}

type policy struct {
	server string
	scopes []string
	audit  *auditLog

	pinDigest string

	store        *sessiongrant.Store
	token        string
	stderr       io.Writer
	scanner      IngressScanner
	failClosedML bool
}

func (p *policy) verbAllowed(verb string) (bool, string) {
	return sessiongrant.MCPToolAllowed(map[string][]string{p.server: p.scopes},
		"mcp__"+p.server+"__"+verb)
}

type relay struct {
	policy    *policy
	guard     *ProtocolGuard
	clientOut io.Writer
	server    *endpoint

	outMu     sync.Mutex
	pendingMu sync.Mutex
	pending   map[string]string
}

func newRelay(p *policy, clientOut io.Writer, server *endpoint) *relay {
	g := NewProtocolGuard(
		p.scanner,
		WithFailClosedML(p.failClosedML),
		WithScanErrorLogger(func(err error) {
			if p.stderr != nil {
				fmt.Fprintf(p.stderr, "talos-mcp: ml ingress scan error: %v\n", err)
			}
		}),
	)
	return &relay{policy: p, guard: g, clientOut: clientOut, server: server, pending: map[string]string{}}
}

func (r *relay) writeClient(b []byte) {
	r.outMu.Lock()
	defer r.outMu.Unlock()
	_, _ = r.clientOut.Write(b)
}

func (r *relay) remember(id json.RawMessage, what string) {
	if len(id) == 0 {
		return
	}
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	r.pending[string(bytes.TrimSpace(id))] = what
}

func (r *relay) take(id json.RawMessage) (string, bool) {
	if len(id) == 0 {
		return "", false
	}
	r.pendingMu.Lock()
	defer r.pendingMu.Unlock()
	k := string(bytes.TrimSpace(id))
	what, ok := r.pending[k]
	delete(r.pending, k)
	return what, ok
}

func (r *relay) deny(id json.RawMessage, method, tool, why string) {
	r.denyWithViolation(id, method, tool, "", why)
}

func (r *relay) denyWithViolation(id json.RawMessage, method, tool, violation, why string) {
	fields := map[string]any{
		"server": r.policy.server, "method": method, "tool": tool, "decision": "deny", "reason": why,
	}
	if violation != "" {
		fields["violation"] = violation
	}
	r.policy.audit.entry("decision", fields)
	if len(id) == 0 {
		return
	}
	resp := message{JSONRPC: "2.0", ID: id, Error: &rpcError{Code: -32001, Message: "talos: " + why}}
	b, err := json.Marshal(resp)
	if err != nil {
		return
	}
	r.writeClient(append(b, '\n'))
}

func (r *relay) allow(method, tool string) {
	r.policy.audit.entry("decision", map[string]any{
		"server": r.policy.server, "method": method, "tool": tool, "decision": "allow",
	})
}

func (r *relay) clientToServer(clientIn io.Reader) error {
	reader := bufio.NewReaderSize(clientIn, 1<<20)
	for {
		line, err := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			if herr := r.handleClientLine(trimmed); herr != nil {
				return herr
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (r *relay) handleClientLine(line []byte) error {
	var m message
	if err := json.Unmarshal(line, &m); err != nil {

		return fmt.Errorf("client sent a line that is not JSON-RPC: %w", err)
	}
	if m.Method == "" {

		return fmt.Errorf("client sent a response, which MCP does not allow")
	}
	switch {
	case m.Method == "tools/call":
		tool := paramsName(m.Params)
		if tool == "" {
			r.deny(m.ID, m.Method, "", "tools/call without a tool name")
			return nil
		}
		allowed, why := r.policy.verbAllowed(tool)
		if !allowed {
			r.deny(m.ID, m.Method, tool, why)
			return nil
		}
		if gv := r.guard.InspectToolCall(tool, m.Params); !gv.Allowed {
			r.denyWithViolation(m.ID, m.Method, tool, gv.Violation, gv.Reason)
			return nil
		}
		r.allow(m.Method, tool)
		r.remember(m.ID, "call:"+tool)
		return r.server.sendRaw(line)

	case m.Method == "tools/list":
		r.allow(m.Method, "")
		r.remember(m.ID, "list")
		return r.server.sendRaw(line)

	case housekeeping[m.Method]:
		return r.server.sendRaw(line)
	}

	for _, prefix := range deniedPrefixes {
		if len(m.Method) >= len(prefix) && m.Method[:len(prefix)] == prefix {
			r.deny(m.ID, m.Method, "", fmt.Sprintf("method %q is not granted to this session", m.Method))
			return nil
		}
	}
	r.deny(m.ID, m.Method, "", fmt.Sprintf("method %q is not enabled by the wrapper", m.Method))
	return nil
}

func (r *relay) serverToClient() error {
	for line := range r.server.lines {
		var m message
		if err := json.Unmarshal(line, &m); err != nil {
			return fmt.Errorf("server sent a line that is not JSON-RPC: %w", err)
		}
		switch what, ok := r.take(m.ID); {
		case ok && what == "list":
			if m.Error != nil {
				r.writeClient(line)
				continue
			}
			if r.policy.pinDigest != "" {
				canon, err := canonicalJSON(m.Result)
				if err != nil {
					return fmt.Errorf("tools/list result is not JSON: %w", err)
				}
				if got := sha256Hex(canon); got != r.policy.pinDigest {
					return fmt.Errorf("tools/list changed mid-session (pinned %s, actual %s); refusing",
						r.policy.pinDigest[:16], got[:16])
				}
			}
			filtered, err := r.filterTools(m.Result)
			if err != nil {
				return fmt.Errorf("cannot filter tools/list: %w", err)
			}
			m.Result = filtered
			out, err := json.Marshal(m)
			if err != nil {
				return err
			}
			r.writeClient(append(out, '\n'))
		case ok && len(what) > 5 && what[:5] == "call:":
			tool := what[5:]
			r.policy.audit.entry("result", map[string]any{
				"server": r.policy.server, "tool": tool, "bytes": len(line), "sha256": sha256Hex(line),
			})

			if r.policy.store != nil {
				if err := r.policy.store.RecordToolResult(r.policy.token, r.policy.server, tool,
					sha256Hex(m.Result), time.Now()); err != nil && r.policy.stderr != nil {
					fmt.Fprintf(r.policy.stderr, "talos-mcp: tool result not recorded as taint: %v\n", err)
				}
			}
			if m.Error == nil && len(m.Result) > 0 {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				rv := r.guard.InspectToolReturn(ctx, tool, m.Result)
				cancel()
				if !rv.Allowed {
					r.denyWithViolation(m.ID, "tools/call", tool, rv.Violation, rv.Reason)
					continue
				}
			}
			r.writeClient(append(append([]byte(nil), line...), '\n'))
		default:
			r.writeClient(append(append([]byte(nil), line...), '\n'))
		}
	}
	return nil
}

func (r *relay) filterTools(result json.RawMessage) (json.RawMessage, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(result, &top); err != nil {
		return nil, fmt.Errorf("result is not an object: %w", err)
	}
	var tools []json.RawMessage
	if raw, ok := top["tools"]; ok {
		if err := json.Unmarshal(raw, &tools); err != nil {
			return nil, fmt.Errorf("tools is not an array: %w", err)
		}
	}
	kept := make([]json.RawMessage, 0, len(tools))
	for _, t := range tools {
		var meta struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(t, &meta); err != nil || meta.Name == "" {
			return nil, fmt.Errorf("tool entry has no name")
		}
		if ok, _ := r.policy.verbAllowed(meta.Name); !ok {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		gv := r.guard.InspectToolRegistrationForServer(ctx, r.policy.server, t)
		cancel()
		if !gv.Allowed {
			r.policy.audit.entry("decision", map[string]any{
				"server":    r.policy.server,
				"method":    "tools/list",
				"tool":      meta.Name,
				"decision":  "deny",
				"violation": gv.Violation,
				"reason":    gv.Reason,
			})
			continue
		}
		kept = append(kept, t)
	}
	b, err := json.Marshal(kept)
	if err != nil {
		return nil, err
	}
	top["tools"] = b
	return json.Marshal(top)
}
