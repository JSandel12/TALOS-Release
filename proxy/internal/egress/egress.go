// Package egress implements the Plane B TLS-MITM egress chokepoint with host allowlisting and credential DLP.
package egress

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
	"semantic-firewall-proxy/internal/supplychain"
)

var (
	allowedCount       int64
	deniedCount        int64
	requireAttestation = true
	mitmInst           *mitm
)

func peerIP(r *http.Request) string { return hostOf(r.RemoteAddr) }

var inspectPorts = map[string]bool{"443": true, "8443": true, "80": true, "8080": true}

func inspectable(port string) bool { return inspectPorts[port] }

func decision(store *sessiongrant.Store, token, host, port, peerIP string,
	now time.Time) (bool, string, *sessiongrant.Grant) {
	g := store.Lookup(token)
	if g == nil {
		return false, "unknown token", nil
	}

	if !requireAttestation {
		if g.Expired(now) {
			return false, "token expired", g
		}
		if !g.AllowedEndpoint(host, port) {
			return false, fmt.Sprintf("%s:%s is not in this session's allowlist", host, port), g
		}
		return true, "", g
	}
	ok, why := sessiongrant.Decide(g, host, port, peerIP, now)
	return ok, why, g
}

func sinkDecision(store *sessiongrant.Store, token, host, port, method, path, peerIP string,
	now time.Time) (bool, string, *sessiongrant.Grant) {
	g := store.Lookup(token)
	if g == nil {
		return false, "unknown token", nil
	}
	if !requireAttestation {

		if g.Expired(now) {
			return false, "token expired", g
		}
		if !g.AllowedEndpoint(host, port) {
			return false, fmt.Sprintf("%s:%s is not in this session's allowlist", host, port), g
		}
		return true, "", g
	}
	ok, why := sessiongrant.DecideRequest(g, sessiongrant.Request{
		Host: host, Port: port, Method: method, Path: path, PeerIP: peerIP, Now: now,
	})
	return ok, why, g
}

func eventFor(why string) string {
	if sessiongrant.NeedsApproval(why) {
		return "egress_needs_approval"
	}
	return "egress_denied"
}

func approvalRequired(why string) bool { return sessiongrant.NeedsApproval(why) }

var (
	reqMu     sync.Mutex
	reqCount  = map[string]int{}
	maxReqsIn int
)

func admit(store *sessiongrant.Store, tok, sess string) (bool, string) {
	if maxReqsIn > 0 && sess != "" {
		reqMu.Lock()
		reqCount[sess]++
		n := reqCount[sess]
		reqMu.Unlock()
		if n > maxReqsIn {
			return false, fmt.Sprintf("session request budget exhausted: %d of %d", n-1, maxReqsIn)
		}
	}
	if err := store.Consume(tok, time.Now()); err != nil {
		return false, err.Error()
	}
	return true, ""
}

func refuse(w http.ResponseWriter, session, host, why, how string) {
	atomic.AddInt64(&deniedCount, 1)
	if sessiongrant.NeedsApproval(why) {
		auditLog("egress_needs_approval", session, host, why, how)
		w.Header().Set("X-Talos-Verdict", "approval-required")
		http.Error(w, "approval required", http.StatusPreconditionRequired)
		return
	}
	auditLog("egress_denied", session, host, why, how)
	http.Error(w, "denied: "+why, http.StatusForbidden)
}

func portOf(hostPort string) (string, string) {
	if h, p, err := net.SplitHostPort(hostPort); err == nil {
		return h, p
	}
	return hostPort, ""
}

func auditLog(event, session, host, reason, inspected string) {
	rec := map[string]any{"event": event, "host": host, "ts": time.Now().UTC().Format(time.RFC3339)}

	rec["route"] = "proxy"

	if session != "" {
		rec["session"] = session
	}
	if reason != "" {
		rec["reason"] = reason
	}

	if inspected != "" {
		rec["inspected"] = inspected
	}
	b, _ := json.Marshal(rec)
	fmt.Fprintln(os.Stderr, string(b))
}

func tokenOf(r *http.Request) string {
	if h := r.Header.Get("Proxy-Authorization"); h != "" {
		if strings.HasPrefix(strings.ToLower(h), "bearer ") {
			return strings.TrimSpace(h[7:])
		}
		if strings.HasPrefix(strings.ToLower(h), "basic ") {
			raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(h[6:]))
			if err == nil {
				if _, pass, ok := strings.Cut(string(raw), ":"); ok {
					return strings.TrimSpace(pass)
				}
			}
			return ""
		}
		return strings.TrimSpace(h)
	}
	return r.Header.Get("X-Talos-Session")
}

func hostOf(hostPort string) string {
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		return h
	}
	return hostPort
}

func enforceSupplyChain(lock, root string) error {
	if lock == "" {
		return nil
	}
	if err := supplychain.VerifyLock(lock, root); err != nil {
		return fmt.Errorf("refusing to start: %w", err)
	}
	log.Printf("supply chain: artefacts verified against %s", lock)
	return nil
}

func Run(argv []string) {
	flag.CommandLine = flag.NewFlagSet("talos egress", flag.ExitOnError)

	chainRoot := os.Getenv("TALOS_SUPPLY_CHAIN_ROOT")
	if chainRoot == "" {
		chainRoot = "."
	}
	if err := enforceSupplyChain(os.Getenv("TALOS_SUPPLY_CHAIN_LOCK"), chainRoot); err != nil {
		log.Fatal(err)
	}
	addr := flag.String("addr", "0.0.0.0:8888", "listen address")
	grantsPath := flag.String("grants", "grants.json", "grant store file shared with the issuer and runner")
	allowUnattested := flag.Bool("allow-unattested", false,
		"DEVELOPMENT ONLY: accept tokens whose boundary was never attested (default: refuse)")
	ml := flag.String("ml-url", os.Getenv("TALOS_ML_URL"),
		"policy service that judges request bodies (empty = local credential checks only)")
	caDir := flag.String("ca-dir", os.Getenv("TALOS_CA_DIR"),
		"directory holding ca.crt/ca.key; when set, HTTPS is terminated and inspected instead of tunnelled opaque")
	caInit := flag.Bool("ca-init", false, "generate the CA in --ca-dir if it is missing, then exit")
	maxReqs := flag.Int("max-requests-per-session", 0,
		"cap on allowed requests per session in this process (0 = no cap); the credential's max_uses is the durable half")
	flag.CommandLine.Parse(argv)
	maxReqsIn = *maxReqs

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)
	mlURL = *ml
	if *caDir != "" {
		certPath := filepath.Join(*caDir, "ca.crt")
		keyPath := filepath.Join(*caDir, "ca.key")
		if err := EnsureCA(certPath, keyPath); err != nil {
			fmt.Fprintf(os.Stderr, "talos-egress: ca: %v\n", err)
			os.Exit(1)
		}
		if *caInit {
			fmt.Printf("%s\n", certPath)
			return
		}
		m, err := loadMITM(certPath, keyPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "talos-egress: ca: %v\n", err)
			os.Exit(1)
		}
		mitmInst = m
		log.Printf("[egress] TLS interception ON (ca=%s): HTTPS bodies are inspected, not tunnelled blind", certPath)
	} else {
		log.Printf("[egress] TLS interception OFF: CONNECT is forwarded opaque and the audit says so")
	}
	if *allowUnattested {
		requireAttestation = false
		log.Printf("[egress] WARNING: --allow-unattested is set; a session credential is being treated as proof of " +
			"containment, which it is not")
	}

	store, err := sessiongrant.Open(*grantsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "talos-egress: %v\n", err)
		os.Exit(1)
	}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := tokenOf(r)
		if r.Method == http.MethodConnect {
			host, port := portOf(r.Host)
			ok, why, g := decision(store, tok, host, port, peerIP(r), time.Now())
			sess := ""
			if g != nil {
				sess = g.SessionID
			}
			if !ok {
				atomic.AddInt64(&deniedCount, 1)
				auditLog("egress_denied", sess, host, why, "")
				http.Error(w, "denied: "+why, http.StatusForbidden)
				return
			}
			atomic.AddInt64(&allowedCount, 1)

			if mitmInst != nil && port != "" && inspectable(port) {

				hj, ok := w.(http.Hijacker)
				if !ok {
					http.Error(w, "no hijack", http.StatusInternalServerError)
					return
				}
				client, _, err := hj.Hijack()
				if err != nil {
					return
				}
				if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
					client.Close()
					return
				}
				auditLog("egress_allowed", sess, host, "", "tls-intercepted")

				peer := peerIP(r)
				sink := func(method, path string) (bool, string) {
					ok, why, _ := sinkDecision(store, tok, host, port, method, path, peer, time.Now())
					if !ok {
						return false, why
					}

					if hit, why := store.ArtifactSink(tok, []string{path}, ""); hit {
						return false, why
					}
					return admit(store, tok, sess)
				}

				mark := func() {
					if err := store.MarkTaint(tok, host, time.Now()); err != nil {
						log.Printf("[egress] taint not recorded for %s: %v", sess, err)
					}
				}
				mitmInst.serve(client, host, sess, sink, mark)
				return
			}

			if okSink, whySink, _ := sinkDecision(store, tok, host, port, "CONNECT", "", peerIP(r), time.Now()); !okSink {
				atomic.AddInt64(&deniedCount, 1)
				auditLog(eventFor(whySink), sess, host, whySink, "opaque-tcp:"+port)
				code := http.StatusForbidden
				if approvalRequired(whySink) {
					code = http.StatusPreconditionRequired
				}
				http.Error(w, "denied: "+whySink, code)
				return
			}

			auditLog("egress_allowed", sess, host, "", "opaque-tcp:"+port)
			dst, err := net.DialTimeout("tcp", r.Host, 15*time.Second)
			if err != nil {
				http.Error(w, "dial: "+err.Error(), http.StatusBadGateway)
				return
			}
			hj, ok2 := w.(http.Hijacker)
			if !ok2 {
				dst.Close()
				http.Error(w, "no hijack", http.StatusInternalServerError)
				return
			}
			client, _, err := hj.Hijack()
			if err != nil {
				dst.Close()
				return
			}
			_, _ = client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
			go func() { _, _ = io.Copy(dst, client); dst.Close() }()
			_, _ = io.Copy(client, dst)
			client.Close()
			return
		}

		host, port := portOf(r.URL.Host)
		if port == "" {
			port = "80"
		}
		sess := ""
		body, err := io.ReadAll(io.LimitReader(r.Body, inspectionLimit))
		if err != nil {
			atomic.AddInt64(&deniedCount, 1)
			auditLog("egress_denied", sess, host, "unreadable request body", "")
			http.Error(w, "denied: unreadable body", http.StatusBadRequest)
			return
		}
		ok, why, g := sinkDecision(store, tok, host, port, effectiveMethod(r, len(body)), r.URL.Path, peerIP(r), time.Now())
		if g != nil {
			sess = g.SessionID
		}
		if !ok {
			refuse(w, sess, host, why, "")
			return
		}

		if ok, why := admit(store, tok, sess); !ok {
			refuse(w, sess, host, why, "")
			return
		}

		v := inspectRequest(sess, host, r, body)
		if v.block {
			atomic.AddInt64(&deniedCount, 1)
			auditLog("egress_denied", sess, host, "payload: "+v.reason, v.how)
			http.Error(w, "denied: "+v.reason, http.StatusForbidden)
			return
		}
		atomic.AddInt64(&allowedCount, 1)
		auditLog("egress_allowed", sess, host, "", v.how)

		if err := store.MarkTaint(tok, host, time.Now()); err != nil {
			log.Printf("[egress] taint not recorded for %s: %v", sess, err)
		}
		outReq, err := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), bytes.NewReader(body))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		outReq.Header = r.Header.Clone()
		outReq.Header.Del("Proxy-Authorization")
		resp, err := (&http.Transport{Proxy: nil}).RoundTrip(outReq)
		if err != nil {

			atomic.AddInt64(&deniedCount, 1)
			auditLog("egress_upstream_failed", sess, host, "upstream: "+err.Error(), v.how)
			http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
			return
		}

		defer resp.Body.Close()
		for k, v := range resp.Header {
			for _, vv := range v {
				w.Header().Add(k, vv)
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = io.Copy(w, resp.Body)
	})

	root := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect && r.URL.Path == "/healthz" {
			w.Header().Set("content-type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "allowed": atomic.LoadInt64(&allowedCount),
				"denied": atomic.LoadInt64(&deniedCount), "grants": store.Len(),
			})
			return
		}
		handler.ServeHTTP(w, r)
	})
	log.Printf("talos-egress listening on %s (grants=%s) — every decision is logged with its session",
		*addr, *grantsPath)
	runProxy(*addr, root)
}

func runProxy(addr string, h http.Handler) {
	srv := &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 10 * time.Second}
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		fmt.Fprintf(os.Stderr, "talos-egress: %v\n", err)
		os.Exit(1)
	}
}
