package fwd

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

func hostIP(t *testing.T) string {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("interface addrs: %v", err)
	}
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLoopback() && ipn.IP.To4() != nil {
			return ipn.IP.String()
		}
	}
	t.Skip("no non-loopback IPv4 on this host; the issuer would refuse a loopback destination")
	return ""
}

func echoServer(t *testing.T, bind string) (port string, stop func()) {
	t.Helper()
	ln, err := net.Listen("tcp", net.JoinHostPort(bind, "0"))
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
		}
	}()
	_, p, _ := net.SplitHostPort(ln.Addr().String())
	return p, func() { ln.Close() }
}

func storeWith(t *testing.T, dests []string, attestedAddr string, untrusted bool) *sessiongrant.Store {
	t.Helper()
	s, err := sessiongrant.Open(filepath.Join(t.TempDir(), "grants.json"))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	g := &sessiongrant.Grant{SessionID: "s-fwd", Workspace: "/w", Destinations: dests,
		Boundary: "docker+egress", ExpiresAt: time.Now().Add(time.Hour)}
	if untrusted {
		g.LocalIngress = []string{"README.md"}
	}
	issued, err := s.Issue(g, time.Now())
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := s.Attest(issued.Token, "b1", []string{attestedAddr}, time.Now()); err != nil {
		t.Fatalf("attest: %v", err)
	}
	return s
}

func mappedAddr(t *testing.T, mapFile, endpoint string) string {
	t.Helper()
	b, err := os.ReadFile(mapFile)
	if err != nil {
		t.Fatalf("map file: %v", err)
	}
	var m map[string]string
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("map json: %v", err)
	}
	addr, ok := m[endpoint]
	if !ok {
		t.Fatalf("no listener for %s in %v", endpoint, m)
	}
	_, port, _ := net.SplitHostPort(addr)
	return "127.0.0.1:" + port
}

func TestGrantedEndpointSplicesThrough(t *testing.T) {
	ip := hostIP(t)
	port, stop := echoServer(t, ip)
	defer stop()
	s := storeWith(t, []string{net.JoinHostPort(ip, port)}, "127.0.0.1", false)
	mapFile := filepath.Join(t.TempDir(), "map.json")
	f := newForwarder(s, 21100, mapFile)
	f.reconcile()
	defer func() {
		for _, ep := range f.active {
			ep.ln.Close()
		}
	}()

	conn, err := net.Dial("tcp", mappedAddr(t, mapFile, net.JoinHostPort(ip, port)))

	if err != nil {
		t.Fatalf("dial mapped endpoint: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("the granted connection did not splice: %v", err)
	}
	if string(buf) != "ping" {
		t.Fatalf("echo mismatch: %q", buf)
	}
}

func TestUnattestedPeerIsRefused(t *testing.T) {
	ip := hostIP(t)
	port, stop := echoServer(t, ip)
	defer stop()
	s := storeWith(t, []string{net.JoinHostPort(ip, port)}, "10.9.9.9", false)
	mapFile := filepath.Join(t.TempDir(), "map.json")
	f := newForwarder(s, 21200, mapFile)
	f.reconcile()
	defer func() {
		for _, ep := range f.active {
			ep.ln.Close()
		}
	}()

	conn, err := net.Dial("tcp", mappedAddr(t, mapFile, net.JoinHostPort(ip, port)))

	if err != nil {
		t.Fatalf("dial mapped endpoint: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = conn.Write([]byte("ping"))
	buf := make([]byte, 16)
	n, _ := conn.Read(buf)
	if n > 0 && strings.Contains(string(buf[:n]), "ping") {
		t.Fatal("an unattested peer reached the upstream")
	}
}

func TestUntrustedSessionHeldOnOpaquePort(t *testing.T) {
	ip := hostIP(t)
	port, stop := echoServer(t, ip)
	defer stop()
	s := storeWith(t, []string{net.JoinHostPort(ip, port)}, "127.0.0.1", true)
	mapFile := filepath.Join(t.TempDir(), "map.json")
	f := newForwarder(s, 21300, mapFile)
	f.reconcile()
	defer func() {
		for _, ep := range f.active {
			ep.ln.Close()
		}
	}()

	conn, err := net.Dial("tcp", mappedAddr(t, mapFile, net.JoinHostPort(ip, port)))

	if err != nil {
		t.Fatalf("dial mapped endpoint: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	got := string(buf[:n])
	if !strings.Contains(got, "approval required") {
		t.Fatalf("want an approval hold naming the reason, got %q", got)
	}
}

func TestBareHostGetsNoListener(t *testing.T) {
	s := storeWith(t, []string{"db.internal"}, "127.0.0.1", false)
	mapFile := filepath.Join(t.TempDir(), "map.json")
	f := newForwarder(s, 21400, mapFile)
	f.reconcile()
	defer func() {
		for _, ep := range f.active {
			ep.ln.Close()
		}
	}()
	if len(f.active) != 0 {
		t.Fatalf("a bare host produced %d listeners: %v", len(f.active), f.active)
	}
	b, _ := os.ReadFile(mapFile)
	if strings.TrimSpace(string(b)) != "{}" {
		t.Fatalf("map file should be empty, got %s", b)
	}
}

var _ = strconv.Itoa
