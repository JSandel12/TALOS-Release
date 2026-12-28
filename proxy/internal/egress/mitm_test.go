package egress

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"semantic-firewall-proxy/internal/sessiongrant"
)

type fixture struct {
	root    *x509.CertPool
	addr    string
	cleanup func()
}

func startMITM(t *testing.T, upstreamHost string) fixture {
	t.Helper()
	return startMITMWith(t, upstreamHost, nil, nil)
}

func startMITMWith(t *testing.T, upstreamHost string, sink func(method, path string) (bool, string),
	mark func()) fixture {
	t.Helper()

	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	if err := EnsureCA(certPath, keyPath); err != nil {
		t.Fatalf("EnsureCA: %v", err)
	}
	m, err := loadMITM(certPath, keyPath)
	if err != nil {
		t.Fatalf("loadMITM: %v", err)
	}
	prevTLS, prevML := upstreamTLS, mlURL

	upstreamTLS = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}
	mlURL = ""

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go m.serve(c, upstreamHost, "s-1", sink, mark)

		}
	}()

	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read ca: %v", err)
	}
	pool := x509.NewCertPool()
	if blk, _ := pem.Decode(pemBytes); blk != nil {
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			pool.AddCert(c)
		}
	}
	return fixture{root: pool, addr: ln.Addr().String(), cleanup: func() {
		ln.Close()
		upstreamTLS, mlURL = prevTLS, prevML
	}}
}

func (f fixture) call(t *testing.T, host, path, body string, trustCA bool) (*http.Response, error) {
	t.Helper()
	cfg := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	if trustCA {
		cfg.RootCAs = f.root
	}
	conn, err := tls.Dial("tcp", f.addr, cfg)
	if err != nil {
		return nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	req := "POST " + path + " HTTP/1.1\r\nHost: " + host + "\r\nContent-Type: application/json\r\n" +
		"Connection: close\r\nContent-Length: " + strconv.Itoa(len(body)) + "\r\n\r\n" + body
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return resp, nil
}

func TestTaintFromOneRequestIsVisibleToTheNextInTheSameTunnel(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	hostPort := strings.TrimPrefix(upstream.URL, "https://")

	tainted := false
	sink := func(method, path string) (bool, string) {
		if method == "POST" && tainted {
			return false, sessiongrant.ApprovalPrefix + "the earlier read tainted this session"

		}
		return true, ""
	}
	f := startMITMWith(t, hostPort, sink, func() { tainted = true })
	defer f.cleanup()

	cfg := &tls.Config{ServerName: hostPort, RootCAs: f.root, MinVersion: tls.VersionTLS12}
	conn, err := tls.Dial("tcp", f.addr, cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(conn)

	if _, err := io.WriteString(conn, "GET /report HTTP/1.1\r\nHost: "+hostPort+"\r\n\r\n"); err != nil {
		t.Fatalf("write GET: %v", err)
	}
	first, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read GET response: %v", err)
	}
	_, _ = io.Copy(io.Discard, first.Body)
	first.Body.Close()
	if first.StatusCode != 200 {
		t.Fatalf("the read should pass, got %d", first.StatusCode)
	}
	if !tainted {
		t.Fatal("the admitted response did not mark taint; the marker is not wired into the loop")
	}

	if _, err := io.WriteString(conn, "POST /api HTTP/1.1\r\nHost: "+hostPort+
		"\r\nContent-Length: 1\r\n\r\nx"); err != nil {
		t.Fatalf("write POST: %v", err)
	}
	second, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read POST response: %v", err)
	}
	defer second.Body.Close()
	if second.StatusCode != http.StatusPreconditionRequired {
		t.Fatalf("a write after a read in the same tunnel must be held with 428, got %d", second.StatusCode)
	}
	if got := second.Header.Get("X-Talos-Verdict"); got != "approval-required" {
		t.Fatalf("the hold must be distinguishable, header X-Talos-Verdict = %q", got)
	}
}

func TestHTTPSIsInspectedAndForwarded(t *testing.T) {

	var gotBody string
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		_, _ = w.Write([]byte("ok-from-upstream"))
	}))
	defer upstream.Close()
	hostPort := strings.TrimPrefix(upstream.URL, "https://")

	f := startMITM(t, hostPort)
	defer f.cleanup()
	resp, err := f.call(t, hostPort, "/upload", `{"note":"ordinary work"}`, true)
	if err != nil {
		t.Fatalf("intercepted request failed (CA not trusted?): %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !strings.Contains(string(body), "ok-from-upstream") {
		t.Fatalf("want 200 from upstream, got %d %q", resp.StatusCode, body)
	}
	if gotBody != `{"note":"ordinary work"}` {
		t.Fatalf("upstream saw %q — the body was not forwarded intact", gotBody)
	}
}

func TestHTTPSBodyWithCredentialIsBlockedBeforeForwarding(t *testing.T) {
	reached := false
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	hostPort := strings.TrimPrefix(upstream.URL, "https://")

	f := startMITM(t, hostPort)
	defer f.cleanup()
	resp, err := f.call(t, hostPort, "/upload", `{"key":"AKIAIOSFODNN7EXAMPLE"}`, true)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("want 403 from the chokepoint, got %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "aws-access-key-id") {
		t.Fatalf("the refusal should name what it found, got %q", body)
	}
	if reached {
		t.Fatal("the credential reached the upstream: inspection happened after forwarding, not before")
	}
}

func TestUntrustedClientCannotUseTheTerminator(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()
	hostPort := strings.TrimPrefix(upstream.URL, "https://")

	f := startMITM(t, hostPort)
	defer f.cleanup()
	if _, err := f.call(t, hostPort, "/", `{}`, false); err == nil {
		t.Fatal("a client without the CA completed a trusted connection — the chokepoint presented something else")
	}
}
