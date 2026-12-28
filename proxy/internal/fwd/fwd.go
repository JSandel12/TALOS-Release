package fwd

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sort"
	"sync"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

type endpoint struct {
	host string
	port string
	ln   net.Listener
}

type forwarder struct {
	store  *sessiongrant.Store
	base   int
	mu     sync.Mutex
	active map[string]*endpoint
	mapf   string
}

func newForwarder(store *sessiongrant.Store, basePort int, mapFile string) *forwarder {
	return &forwarder{store: store, base: basePort, active: map[string]*endpoint{}, mapf: mapFile}
}

func (f *forwarder) reconcile() {

	want := f.store.GrantedEndpoints(time.Now())

	f.mu.Lock()
	defer f.mu.Unlock()

	for key := range f.active {
		if !want[key] {
			_ = f.active[key].ln.Close()
			delete(f.active, key)
			log.Printf("[fwd] closed %s", key)
		}
	}
	keys := make([]string, 0, len(want))
	for key := range want {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if _, ok := f.active[key]; ok {
			continue
		}
		host, port, err := net.SplitHostPort(key)
		if err != nil {
			log.Printf("[fwd] skipping %q: %v", key, err)
			continue
		}
		ln, err := net.Listen("tcp", fmt.Sprintf("0.0.0.0:%d", f.base+len(f.active)))
		if err != nil {
			log.Printf("[fwd] cannot listen for %s: %v", key, err)
			continue
		}
		ep := &endpoint{host: host, port: port, ln: ln}
		f.active[key] = ep
		log.Printf("[fwd] %s -> %s", key, ln.Addr())
		go f.serve(ep)
	}
	f.writeMapLocked()
}

func (f *forwarder) serve(ep *endpoint) {
	for {
		conn, err := ep.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(conn, ep)
	}
}

func (f *forwarder) handle(conn net.Conn, ep *endpoint) {
	defer conn.Close()
	peerHost, _, err := net.SplitHostPort(conn.RemoteAddr().String())
	if err != nil {
		return
	}
	g, why := f.grantForPeer(peerHost, time.Now())
	if g == nil {
		audit("egress_denied", "", ep, peerHost, "forwarder", why)
		return
	}
	ok, reason := sessiongrant.DecideRequest(g, sessiongrant.Request{
		Host: ep.host, Port: ep.port, Method: "", Path: "", PeerIP: peerHost, Now: time.Now(),
	})
	if !ok {

		audit(eventFor(reason), g.SessionID, ep, peerHost, "forwarder", reason)
		_, _ = conn.Write([]byte("talos-fwd: " + reason + "\r\n"))
		return
	}
	upstream, err := net.DialTimeout("tcp", net.JoinHostPort(ep.host, ep.port), 10*time.Second)
	if err != nil {
		audit("egress_upstream_failed", g.SessionID, ep, peerHost, "forwarder", "dial: "+err.Error())
		return
	}
	defer upstream.Close()
	audit("egress_allowed", g.SessionID, ep, peerHost, "forwarder", "")
	splice(conn, upstream)
}

func (f *forwarder) grantForPeer(peer string, now time.Time) (*sessiongrant.Grant, string) {
	for _, g := range f.store.Live(now) {
		for _, a := range g.BoundaryAddrs {
			if a == peer {
				if !g.Attested {
					return nil, "session boundary has not been attested"
				}
				return g, ""
			}
		}
	}
	return nil, fmt.Sprintf("peer %s is not the attested boundary of any live session", peer)
}

func splice(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
}

func eventFor(why string) string {
	if sessiongrant.NeedsApproval(why) {
		return "egress_needs_approval"
	}
	return "egress_denied"
}

func audit(event, session string, ep *endpoint, peer, route, reason string) {
	rec := map[string]any{
		"event": event, "host": ep.host, "port": ep.port, "transport": "tcp",
		"route": route, "peer": peer, "ts": time.Now().UTC().Format(time.RFC3339),
	}
	if session != "" {
		rec["session"] = session
	}
	if reason != "" {
		rec["reason"] = reason
	}
	b, _ := json.Marshal(rec)
	fmt.Fprintln(os.Stderr, string(b))
}

func Run(argv []string) {
	flag.CommandLine = flag.NewFlagSet("talos fwd", flag.ExitOnError)
	grantsPath := flag.String("grants", "grants.json", "grant store shared with issuer, runner and egress proxy")
	basePort := flag.Int("base-port", 15000, "first port handed to a mapped endpoint")
	mapFile := flag.String("map-file", "fwd-map.json", "where to write the endpoint -> listener map for the runner")
	interval := flag.Duration("reconcile", 2*time.Second, "how often to re-read the grant store")
	flag.CommandLine.Parse(argv)

	store, err := sessiongrant.Open(*grantsPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "talos-fwd: %v\n", err)
		os.Exit(1)
	}
	f := newForwarder(store, *basePort, *mapFile)
	f.reconcile()
	log.Printf("[fwd] listening; map file %s, %d endpoints", *mapFile, len(f.active))
	for range time.Tick(*interval) {
		f.reconcile()
	}
}

func (f *forwarder) writeMapLocked() {
	m := map[string]string{}
	for key, ep := range f.active {
		m[key] = ep.ln.Addr().String()
	}
	b, _ := json.MarshalIndent(m, "", " ")
	if err := os.WriteFile(f.mapf, b, 0o644); err != nil {
		log.Printf("[fwd] map file: %v", err)
	}
}
