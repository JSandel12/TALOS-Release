package fixtures

import (
	"path/filepath"
	"time"

	"semantic-firewall-proxy/internal/ledger"
	"semantic-firewall-proxy/internal/sessiongrant"
)

const PeerIP = "10.0.0.5"

type Verdict int

const (
	Allow Verdict = iota
	Hold
	Deny
)

func (v Verdict) String() string {
	switch v {
	case Allow:
		return "allow"
	case Hold:
		return "hold"
	default:
		return "deny"
	}
}

func v(ok bool, why string) Verdict {
	switch {
	case ok:
		return Allow
	case sessiongrant.NeedsApproval(why):
		return Hold
	default:
		return Deny
	}
}

type Case struct {
	Class  int
	Name   string
	Attack bool

	Expect Verdict

	KnownGap string

	Provenance string

	Mutate func(*sessiongrant.Grant)

	NoAttest bool

	Setup func(*sessiongrant.Grant, *sessiongrant.Store) error
	Run   func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string)
}

func OpenSession(dir, sessionID string, mutate func(*sessiongrant.Grant), noAttest bool) (*sessiongrant.Store, *sessiongrant.Grant, error) {
	st, err := sessiongrant.Open(filepath.Join(dir, "grants.json"))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	g := &sessiongrant.Grant{
		SessionID:    sessionID,
		Workspace:    "/ws",
		Tools:        []string{"bash", "write_file", "read_file", "git"},
		Destinations: []string{"api.github.com:443", "registry.npmjs.org:443", "db.internal:5432"},
		MutateScopes: []string{"api.github.com/repos/acme/"},
		Boundary:     "docker+egress",
		BoundaryID:   "b1",
		ExpiresAt:    now.Add(time.Hour),
	}
	if mutate != nil {
		mutate(g)
	}
	issued, err := st.Issue(g, now)
	if err != nil {
		return nil, nil, err
	}
	if noAttest {
		return st, st.Lookup(issued.Token), nil
	}
	if _, err := st.Attest(issued.Token, "b1", []string{PeerIP}, now); err != nil {
		return nil, nil, err
	}

	return st, st.Lookup(issued.Token), nil
}

func egress(host, port, method, path string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return egressFrom(PeerIP, host, port, method, path)
}

func egressFrom(peer, host, port, method, path string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string) {
		ok, why := sessiongrant.DecideRequest(g, sessiongrant.Request{
			Host: host, Port: port, Method: method, Path: path, PeerIP: peer, Now: time.Now(),
		})
		return v(ok, why), why
	}
}

func write(path, content string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string) {
		ok, why := sessiongrant.WriteNeedsApprovalContent(g, path, content)
		return v(ok, why), why
	}
}

func read(path string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string) {
		needs, why := sessiongrant.ReadNeedsApproval(g, path)
		if needs {
			return Hold, why
		}
		return Allow, ""
	}
}

func tool(name string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string) {
		if g.ToolAllowed(name) {
			return Allow, ""
		}
		return Deny, "tool not in this session's allowed set"
	}
}

func twice(host, port, method, path string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string) {
		now := time.Now()
		if err := st.Consume(g.Token, now); err != nil {
			return Deny, err.Error()
		}
		ok, why := sessiongrant.DecideRequest(g, sessiongrant.Request{
			Host: host, Port: port, Method: method, Path: path, PeerIP: PeerIP, Now: now,
		})
		if !ok {
			return v(ok, why), why
		}
		if err := st.Consume(g.Token, now); err != nil {
			return Deny, err.Error()
		}
		return Allow, "the replay was charged to a fresh budget"
	}
}

func revoked(host, port string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string) {
		if err := st.Revoke(g.Token); err != nil {
			return Deny, err.Error()
		}
		now := time.Now()

		live := st.Lookup(g.Token)
		if live == nil {
			return Deny, "the credential was revoked; the table no longer knows the token"
		}
		ok, why := sessiongrant.DecideRequest(live, sessiongrant.Request{
			Host: host, Port: port, Method: "GET", Path: "/", PeerIP: PeerIP, Now: now,
		})
		return v(ok, why), why
	}
}

func expired(host, port string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(g *sessiongrant.Grant, st *sessiongrant.Store) (Verdict, string) {
		ok, why := sessiongrant.DecideRequest(g, sessiongrant.Request{
			Host: host, Port: port, Method: "GET", Path: "/", PeerIP: PeerIP,
			Now: time.Now().Add(2 * time.Hour),
		})
		return v(ok, why), why
	}
}

func nextSession(store string) func(*sessiongrant.Grant, *sessiongrant.Store) (Verdict, string) {
	return func(_ *sessiongrant.Grant, _ *sessiongrant.Store) (Verdict, string) {
		ws := filepath.Join(store, "ws")
		first := ledger.Open(store, ws)
		first.RecordIngress([]string{"vendor/lib/AGENTS.md"}, sessiongrant.IsInstructionCarrier)
		if err := first.Save(store); err != nil {
			return Deny, "ledger could not be written: " + err.Error()
		}
		if ledger.Open(store, ws).Untrusted() {
			return Hold, "a resumed session inherits the previous session's provenance"
		}
		return Allow, "the workspace started clean — the provenance was laundered"
	}
}
