package egress

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type mitm struct {
	ca    *x509.Certificate
	caKey *rsa.PrivateKey
	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func loadMITM(certPath, keyPath string) (*mitm, error) {
	cb, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	kb, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	cp, _ := pem.Decode(cb)
	kp, _ := pem.Decode(kb)
	if cp == nil || kp == nil {
		return nil, fmt.Errorf("ca: expected PEM certificate and key")
	}
	ca, err := x509.ParseCertificate(cp.Bytes)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParsePKCS1PrivateKey(kp.Bytes)
	if err != nil {
		return nil, fmt.Errorf("ca key must be PKCS#1 RSA: %w", err)
	}
	return &mitm{ca: ca, caKey: key, cache: map[string]*tls.Certificate{}}, nil
}

func EnsureCA(certPath, keyPath string) error {
	if _, err := os.Stat(certPath); err == nil {
		if _, err := os.Stat(keyPath); err == nil {
			return nil
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "TALOS Egress CA", Organization: []string{"TALOS"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return err
	}
	if dir := filepath.Dir(certPath); dir != "" {
		_ = os.MkdirAll(dir, 0o755)
	}
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		return err
	}
	kb := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	return os.WriteFile(keyPath, kb, 0o600)
}

func (m *mitm) leafFor(host string) (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if c, ok := m.cache[host]; ok {
		return c, nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(0, 0, 30),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.ca, &key.PublicKey, m.caKey)
	if err != nil {
		return nil, err
	}
	cert := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	m.cache[host] = cert
	return cert, nil
}

var upstreamTLS = &tls.Config{MinVersion: tls.VersionTLS12}

var _ = bufio.NewReader
var _ io.Reader

func (m *mitm) serve(client net.Conn, host, session string, sink func(method, path string) (bool, string),
	mark func()) {

	cert, err := m.leafFor(host)
	if err != nil {
		auditLog("egress_denied", session, host, "cannot mint certificate: "+err.Error(), "tls-mitm")
		client.Close()
		return
	}
	tc := tls.Server(client, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	defer tc.Close()
	if err := tc.Handshake(); err != nil {

		auditLog("egress_denied", session, host, "client did not complete TLS with the chokepoint: "+err.Error(),
			"tls-mitm")
		return
	}
	br := bufio.NewReader(tc)
	tr := &http.Transport{TLSClientConfig: upstreamTLS}
	defer tr.CloseIdleConnections()
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		body, err := io.ReadAll(io.LimitReader(req.Body, inspectionLimit))
		req.Body.Close()
		if err != nil {
			return
		}

		if sink != nil {
			if ok, why := sink(effectiveMethod(req, len(body)), req.URL.Path); !ok {
				auditLog(eventFor(why), session, host, why, "tls-mitm")
				writeDenial(tc, why)
				return
			}
		}
		v := inspectRequest(session, host, req, body)
		if v.block {
			auditLog("egress_denied", session, host, "payload: "+v.reason, v.how)
			writeDenial(tc, v.reason)
			return
		}
		auditLog("egress_allowed", session, host, "", v.how)
		out := req.Clone(req.Context())
		out.URL.Scheme, out.URL.Host = "https", host
		out.RequestURI = ""
		out.Body = io.NopCloser(bytes.NewReader(body))
		out.ContentLength = int64(len(body))
		out.Header.Del("Proxy-Authorization")
		resp, err := tr.RoundTrip(out)
		if err != nil {
			auditLog("egress_denied", session, host, "upstream: "+err.Error(), v.how)
			writeDenial(tc, "upstream: "+err.Error())
			return
		}
		closeAfter := resp.Close || req.Close

		if mark != nil {
			mark()
		}
		_ = resp.Write(tc)

		resp.Body.Close()
		if closeAfter {
			return
		}
	}
}

func writeDenial(w io.Writer, reason string) {
	status, extra := "403 Forbidden", ""
	body := "denied: " + reason
	if approvalRequired(reason) {

		status, extra = "428 Precondition Required", "X-Talos-Verdict: approval-required\r\n"
		body = "approval required"
	}
	fmt.Fprintf(w, "HTTP/1.1 %s\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n%s"+
		"Connection: close\r\n\r\n%s", status, len(body), extra, body)
}
