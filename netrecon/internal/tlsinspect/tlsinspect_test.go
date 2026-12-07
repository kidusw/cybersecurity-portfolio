package tlsinspect

import (
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// now is the fixed "current time" for every test, so certificate validity
// does not depend on when the tests run.
var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

// issued is a certificate and its key.
type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

type certSpec struct {
	cn        string
	dns       []string
	ips       []net.IP
	notBefore time.Time
	notAfter  time.Time
	isCA      bool
	rsaBits   int     // 0: ECDSA P-256
	parent    *issued // nil: self-signed
}

var serial int64

// makeCert creates a certificate in-test with crypto/x509. Nothing is read
// from disk and no real CA is involved.
func makeCert(t *testing.T, s certSpec) *issued {
	t.Helper()
	var key crypto.Signer
	var err error
	if s.rsaBits > 0 {
		key, err = rsa.GenerateKey(rand.Reader, s.rsaBits)
	} else {
		key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	}
	if err != nil {
		t.Fatal(err)
	}
	if s.notBefore.IsZero() {
		s.notBefore = now.Add(-30 * 24 * time.Hour)
	}
	if s.notAfter.IsZero() {
		s.notAfter = now.Add(365 * 24 * time.Hour)
	}
	serial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: s.cn},
		DNSNames:              s.dns,
		IPAddresses:           s.ips,
		NotBefore:             s.notBefore,
		NotAfter:              s.notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  s.isCA,
	}
	if s.isCA {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	parent, parentKey := tmpl, key
	if s.parent != nil {
		parent, parentKey = s.parent.cert, s.parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, key.Public(), parentKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &issued{cert: cert, key: key}
}

// serveTLS starts a TLS server on 127.0.0.1 presenting chain (leaf first).
// After the handshake it answers a HEAD request like an HTTP server, so
// tests can check service detection inside TLS.
func serveTLS(t *testing.T, chain []*issued, maxVersion uint16) int {
	t.Helper()
	cert := tls.Certificate{PrivateKey: chain[0].key, Leaf: chain[0].cert}
	for _, c := range chain {
		cert.Certificate = append(cert.Certificate, c.cert.Raw)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10, MaxVersion: maxVersion}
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
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(2 * time.Second))
				line, err := bufio.NewReader(c).ReadString('\n')
				if err == nil && strings.HasPrefix(line, "HEAD ") {
					_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nServer: testsrv/1.0\r\n\r\n"))
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

var (
	byName = models.Target{Host: "lab.test", IP: net.IPv4(127, 0, 0, 1)}
	byIP   = models.Target{Host: "127.0.0.1", IP: net.IPv4(127, 0, 0, 1)}
)

func ids(fs []models.Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.ID)
	}
	slices.Sort(out)
	return out
}

func TestInspect(t *testing.T) {
	root := makeCert(t, certSpec{cn: "NetRecon Test Root", isCA: true})
	inter := makeCert(t, certSpec{cn: "NetRecon Test Intermediate", isCA: true, parent: root})
	day := 24 * time.Hour

	tests := []struct {
		name       string
		chain      func() []*issued
		maxVersion uint16
		target     models.Target
		untrusted  bool // verify against an empty root pool
		want       []string
		check      func(t *testing.T, info *models.TLSInfo)
	}{
		{
			name: "good chain via intermediate",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, parent: inter}), inter}
			},
			target: byName,
			want:   nil,
			check: func(t *testing.T, info *models.TLSInfo) {
				if !info.Verified || info.SelfSigned || info.Expired || info.HostnameMatch == nil || !*info.HostnameMatch {
					t.Errorf("want verified, matching, not self-signed: %+v", info)
				}
				if info.Version != "TLS 1.3" || info.ServerName != "lab.test" || info.Subject != "CN=lab.test" ||
					info.Issuer != "CN=NetRecon Test Intermediate" || info.PublicKey != "ECDSA P-256" ||
					!slices.Equal(info.SANs, []string{"lab.test"}) {
					t.Errorf("unexpected details: %+v", info)
				}
			},
		},
		{
			name: "expired",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, notAfter: now.Add(-day), parent: root})}
			},
			target: byName,
			want:   []string{FindingExpired},
			check: func(t *testing.T, info *models.TLSInfo) {
				if !info.Expired || !info.Verified {
					t.Errorf("want expired but chain verified (checked inside its validity): %+v", info)
				}
			},
		},
		{
			name: "not yet valid",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, notBefore: now.Add(day), parent: root})}
			},
			target: byName,
			want:   []string{FindingNotYetValid},
		},
		{
			name: "expiring soon",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, notAfter: now.Add(10 * day), parent: root})}
			},
			target: byName,
			want:   []string{FindingExpiringSoon},
		},
		{
			name:   "self-signed",
			chain:  func() []*issued { return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}})} },
			target: byName,
			want:   []string{FindingSelfSigned},
			check: func(t *testing.T, info *models.TLSInfo) {
				if !info.SelfSigned || info.Verified || info.VerifyError == "" {
					t.Errorf("want self-signed and unverified with a reason: %+v", info)
				}
			},
		},
		{
			name: "untrusted root",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, parent: root})}
			},
			target:    byName,
			untrusted: true,
			want:      []string{FindingUntrusted},
		},
		{
			name: "hostname mismatch",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "other.test", dns: []string{"other.test"}, parent: root})}
			},
			target: byName,
			want:   []string{FindingHostnameMismatch},
		},
		{
			name: "IP target: no SNI, no hostname check",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "other.test", dns: []string{"other.test"}, parent: root})}
			},
			target: byIP,
			want:   nil,
			check: func(t *testing.T, info *models.TLSInfo) {
				if info.ServerName != "" || info.HostnameMatch != nil {
					t.Errorf("want no SNI and no hostname check: %+v", info)
				}
			},
		},
		{
			name: "TLS 1.1 only",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, parent: root})}
			},
			maxVersion: tls.VersionTLS11,
			target:     byName,
			want:       []string{FindingWeakVersion},
		},
		{
			name: "1024-bit RSA key",
			chain: func() []*issued {
				return []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, rsaBits: 1024, parent: root})}
			},
			target: byName,
			want:   []string{FindingWeakKey},
			check: func(t *testing.T, info *models.TLSInfo) {
				if info.PublicKey != "RSA 1024" {
					t.Errorf("public key = %q, want RSA 1024", info.PublicKey)
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			port := serveTLS(t, tc.chain(), tc.maxVersion)
			roots := x509.NewCertPool()
			if !tc.untrusted {
				roots.AddCert(root.cert)
			}
			in := Inspector{Timeout: 2 * time.Second, Roots: roots, Now: func() time.Time { return now }}

			info, _, findings := in.Inspect(context.Background(), tc.target, port, nil)
			if info == nil {
				t.Fatal("Inspect returned no TLS info")
			}
			if got := ids(findings); !slices.Equal(got, tc.want) {
				t.Errorf("findings = %v, want %v\n%+v", got, tc.want, findings)
			}
			for _, f := range findings {
				if f.Port != port || f.Target != tc.target.String() || f.Title == "" || f.Detail == "" || f.Severity == "" {
					t.Errorf("incomplete finding: %+v", f)
				}
			}
			if tc.check != nil {
				tc.check(t, info)
			}
		})
	}
}

func TestInspectIdentifiesServiceInsideTLS(t *testing.T) {
	root := makeCert(t, certSpec{cn: "root", isCA: true})
	port := serveTLS(t, []*issued{makeCert(t, certSpec{cn: "lab.test", dns: []string{"lab.test"}, parent: root})}, 0)
	roots := x509.NewCertPool()
	roots.AddCert(root.cert)

	var sawTLS bool
	in := Inspector{
		Timeout: 2 * time.Second, Roots: roots, Now: func() time.Time { return now },
		Identify: func(_ context.Context, conn net.Conn, _ int) *models.Service {
			_, sawTLS = conn.(*tls.Conn)
			_, _ = conn.Write([]byte("HEAD / HTTP/1.0\r\n\r\n"))
			buf := make([]byte, 256)
			n, _ := conn.Read(buf)
			if strings.Contains(string(buf[:n]), "Server: testsrv/1.0") {
				return &models.Service{Name: "http", Product: "testsrv", Version: "1.0", Confidence: models.ConfidenceHigh}
			}
			return nil
		},
	}
	guess := &models.Service{Name: "https", Confidence: models.ConfidenceLow}
	info, svc, _ := in.Inspect(context.Background(), byName, port, guess)
	if info == nil || !sawTLS {
		t.Fatalf("no TLS (info=%v, identify saw TLS conn=%v)", info, sawTLS)
	}
	if svc == nil || svc.Name != "https" || svc.Product != "testsrv" || svc.Confidence != models.ConfidenceHigh {
		t.Errorf("service = %+v, want https testsrv (high)", svc)
	}

	// A more confident plain-text result is not replaced.
	sure := &models.Service{Name: "imap", Confidence: models.ConfidenceHigh}
	if _, svc, _ := in.Inspect(context.Background(), byName, port, sure); svc != sure {
		t.Errorf("service = %+v, want the high-confidence one kept", svc)
	}
}

func TestInspectNotTLS(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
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
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6\r\n"))
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	svc := &models.Service{Name: "ssh", Confidence: models.ConfidenceHigh}
	info, got, findings := Inspector{Timeout: time.Second}.Inspect(context.Background(), byIP, port, svc)
	if info != nil || got != svc || findings != nil {
		t.Errorf("Inspect on plain text = %v, %v, %v; want nil, unchanged, nil", info, got, findings)
	}
}

func TestInspectUnknownBecomesTLS(t *testing.T) {
	port := serveTLS(t, []*issued{makeCert(t, certSpec{cn: "x"})}, 0)
	in := Inspector{Timeout: 2 * time.Second, Now: func() time.Time { return now }}
	_, svc, _ := in.Inspect(context.Background(), byIP, port, &models.Service{Name: "unknown", Confidence: models.ConfidenceLow})
	if svc == nil || svc.Name != "tls" || svc.Confidence != models.ConfidenceMedium {
		t.Errorf("service = %+v, want tls (medium)", svc)
	}
}

func TestCandidate(t *testing.T) {
	silent := &models.Service{Name: "unknown", Confidence: models.ConfidenceLow}
	tests := []struct {
		name string
		port int
		svc  *models.Service
		want bool
	}{
		{"443 without service detection", 443, nil, true},
		{"8443 with a guess", 8443, &models.Service{Name: "https-alt", Confidence: models.ConfidenceLow}, true},
		{"silent unknown port", 40000, silent, true},
		{"TLS alert seen", 8080, &models.Service{Name: "tls", Banner: "TLS alert", Confidence: models.ConfidenceMedium}, true},
		{"identified plain text", 22, &models.Service{Name: "ssh", Banner: "SSH-2.0-x", Confidence: models.ConfidenceHigh}, false},
		{"unknown banner", 40000, &models.Service{Name: "unknown", Banner: "hello", Confidence: models.ConfidenceLow}, false},
		{"no service detection, other port", 40000, nil, false},
	}
	for _, tc := range tests {
		if got := (Inspector{}).Candidate(tc.port, tc.svc); got != tc.want {
			t.Errorf("%s: Candidate = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestCleanStripsControlCharacters(t *testing.T) {
	if got := clean("CN=evil\x1b[2J\x07name"); got != "CN=evil[2Jname" {
		t.Errorf("clean = %q", got)
	}
	if got := clean(strings.Repeat("a", 300)); len(got) != 259 {
		t.Errorf("clean did not cap length: %d", len(got))
	}
}
