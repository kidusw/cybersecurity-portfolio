package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

// selfSignedTLSPort starts a TLS server on 127.0.0.1 with a self-signed
// certificate for lab.test, generated in-test, and returns its port.
func selfSignedTLSPort(t *testing.T) int {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "lab.test"},
		DNSNames:     []string{"lab.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				// Handshake (or give up), then hang up.
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				_ = c.(*tls.Conn).Handshake()
				_ = c.Close()
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestScanInspectsTLS(t *testing.T) {
	port := selfSignedTLSPort(t)
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")
	base := []string{"scan", "--scope-file", scopeFile, "-t", "lab.test", "-p", strconv.Itoa(port), "--rate", "1000", "--no-dns"}

	code, stdout, stderr := runCLIWith(context.Background(), labDNS{}, base...)
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	rep := decodeReport(t, stdout)
	if len(rep.Results) != 1 || rep.Results[0].TLS == nil {
		t.Fatalf("results = %+v, want one open port with TLS details", rep.Results)
	}
	info := rep.Results[0].TLS
	if !info.SelfSigned || info.Subject != "CN=lab.test" || info.ServerName != "lab.test" ||
		info.HostnameMatch == nil || !*info.HostnameMatch {
		t.Errorf("TLS = %+v, want self-signed CN=lab.test matching lab.test", info)
	}
	if svc := rep.Results[0].Service; svc == nil || svc.Name != "tls" {
		t.Errorf("service = %+v, want tls", svc)
	}
	found := false
	for _, f := range rep.Findings {
		found = found || (f.ID == "TLS-SELF-SIGNED" && f.Port == port)
	}
	if !found {
		t.Errorf("findings = %+v, want TLS-SELF-SIGNED on port %d", rep.Findings, port)
	}
	if !strings.Contains(stderr, "Findings (1)") || !strings.Contains(stderr, "self-signed") {
		t.Errorf("summary does not show TLS findings:\n%s", stderr)
	}

	code, stdout, stderr = runCLIWith(context.Background(), labDNS{}, append(base, "--no-tls")...)
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	rep = decodeReport(t, stdout)
	if len(rep.Results) != 1 || rep.Results[0].TLS != nil || len(rep.Findings) != 0 {
		t.Errorf("with --no-tls: results = %+v, findings = %+v; want no TLS", rep.Results, rep.Findings)
	}
}
