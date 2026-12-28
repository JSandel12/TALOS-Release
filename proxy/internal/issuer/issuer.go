package issuer

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

type issueRequest struct {
	SessionID string   `json:"session_id"`
	Workspace string   `json:"workspace"`
	Tools     []string `json:"allowed_tools"`

	MCPTools     map[string][]string `json:"mcp_tools,omitempty"`
	Destinations []string            `json:"allowed_destinations"`
	BoundaryKind string              `json:"boundary_kind"`
	Profile      string              `json:"profile,omitempty"`

	TaintStrict bool   `json:"taint_strict,omitempty"`
	BoundaryID  string `json:"boundary_id"`
	TTLSeconds  int    `json:"ttl_seconds"`

	MaxUses int `json:"max_uses,omitempty"`
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("content-type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func Run(argv []string) {
	flag.CommandLine = flag.NewFlagSet("talos issuer", flag.ExitOnError)
	addr := flag.String("addr", "127.0.0.1:9443", "listen address")
	grantsPath := flag.String("grants", "grants.json", "grant store file shared with the runner and egress proxy")
	egressNet := flag.String("egress-network", os.Getenv("TALOS_EGRESS_NETWORK"),
		"name of the --internal network a docker+egress container must be attached to (checked by attestation)")
	allowUnverified := flag.Bool("allow-unverified", false,
		"DEVELOPMENT ONLY: accept a boundary_kind no one can check (default: refuse)")
	flag.CommandLine.Parse(argv)
	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	store, err := sessiongrant.Open(*grantsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "talos-issuer: %v\n", err)
		os.Exit(1)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "grants": store.Len()})
	})

	mux.HandleFunc("/session", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST only"})
			return
		}
		var req issueRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json: " + err.Error()})
			return
		}
		if req.SessionID == "" || req.Workspace == "" {
			writeJSON(w, 400, map[string]string{"error": "session_id and workspace are required"})
			return
		}
		ttl := req.TTLSeconds
		if ttl <= 0 {
			ttl = 3600
		}
		dests := req.Destinations
		if req.Profile != "" {
			expanded, ok := sessiongrant.ExpandProfile(req.Profile)
			if !ok {

				writeJSON(w, 400, map[string]string{
					"error": fmt.Sprintf("unknown profile %q; known: %s", req.Profile,
						strings.Join(sessiongrant.ProfileNames(), ", "))})
				return
			}
			dests = append(dests, expanded...)
		}
		g := &sessiongrant.Grant{
			SessionID: req.SessionID, Workspace: req.Workspace,
			Tools: req.Tools, MCPTools: req.MCPTools, Destinations: dests,
			Boundary: req.BoundaryKind, BoundaryID: req.BoundaryID,
			TaintStrict: req.TaintStrict,
			MaxUses:     req.MaxUses,

			ExpiresAt: time.Now().Add(time.Duration(ttl) * time.Second),
		}
		issued, err := store.Issue(g, time.Now())
		if err != nil {

			log.Printf("[issuer] refused session %q: %v", req.SessionID, err)
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		log.Printf("[issuer] issued %s for session %q boundary=%s ttl=%ds",
			issued.Token[:8]+"…", issued.SessionID, issued.Boundary, ttl)
		writeJSON(w, 201, map[string]any{"token": issued.Token,
			"expires_at":    issued.ExpiresAt.UTC().Format(time.RFC3339),
			"boundary_kind": issued.Boundary})
	})

	mux.HandleFunc("/session/", func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.URL.Path, "/session/")
		if token == "" {
			writeJSON(w, 400, map[string]string{"error": "token required"})
			return
		}
		switch r.Method {
		case http.MethodDelete:
			if err := store.Revoke(token); err != nil {
				writeJSON(w, 500, map[string]string{"error": err.Error()})
				return
			}
			log.Printf("[issuer] revoked %s…", token[:min(8, len(token))])
			w.WriteHeader(204)
		case http.MethodGet:
			g := store.Lookup(token)
			if g == nil {
				writeJSON(w, 404, map[string]string{"error": "no such grant"})
				return
			}
			writeJSON(w, 200, g)
		default:
			writeJSON(w, 405, map[string]string{"error": "GET or DELETE only"})
		}
	})

	mux.HandleFunc("/attest/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST only"})
			return
		}
		token := strings.TrimPrefix(r.URL.Path, "/attest/")
		g := store.Lookup(token)
		if g == nil {
			writeJSON(w, 404, map[string]string{"error": "no such grant"})
			return
		}
		var body struct {
			BoundaryID string   `json:"boundary_id"`
			Addrs      []string `json:"boundary_addrs,omitempty"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]string{"error": "bad json: " + err.Error()})
			return
		}
		g.BoundaryID = body.BoundaryID
		var addrs []string
		if *allowUnverified {
			log.Printf("[issuer] WARNING: --allow-unverified is set; %q is taken on trust", g.SessionID)
			addrs = body.Addrs
		} else {
			verified, err := VerifyBoundary(g, *egressNet)
			if err != nil {
				log.Printf("[issuer] refused attestation for %q: %v", g.SessionID, err)
				writeJSON(w, 403, map[string]string{"error": err.Error()})
				return
			}
			addrs = verified
		}
		attested, err := store.Attest(token, body.BoundaryID, addrs, time.Now())
		if err != nil {
			writeJSON(w, 500, map[string]string{"error": err.Error()})
			return
		}
		log.Printf("[issuer] attested %s… session=%q boundary=%s id=%s addrs=%v",
			token[:min(8, len(token))], attested.SessionID, attested.Boundary, attested.BoundaryID,
			attested.BoundaryAddrs)
		writeJSON(w, 200, map[string]any{"attested": true, "boundary_kind": attested.Boundary,
			"boundary_id": attested.BoundaryID, "boundary_addrs": attested.BoundaryAddrs})
	})

	log.Printf("talos-issuer listening on %s (grants=%s, known boundaries=%d)",
		*addr, *grantsPath, len(sessiongrant.KnownBoundaries))
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "talos-issuer: %v\n", err)
		os.Exit(1)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
