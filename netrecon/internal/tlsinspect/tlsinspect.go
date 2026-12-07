// Package tlsinspect performs a TLS handshake with an open port, records the
// negotiated version, cipher suite and leaf certificate, verifies the chain
// and hostname separately, and turns problems into findings.
//
// The handshake uses InsecureSkipVerify so that broken certificates can still
// be inspected; trust is decided afterwards with x509.Certificate.Verify and
// VerifyHostname, and a failure there is a finding, not an error.
package tlsinspect

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// Finding IDs.
const (
	FindingExpired          = "TLS-EXPIRED"
	FindingNotYetValid      = "TLS-NOT-YET-VALID"
	FindingExpiringSoon     = "TLS-EXPIRING-SOON"
	FindingSelfSigned       = "TLS-SELF-SIGNED"
	FindingUntrusted        = "TLS-UNTRUSTED-CHAIN"
	FindingHostnameMismatch = "TLS-HOSTNAME-MISMATCH"
	FindingWeakVersion      = "TLS-WEAK-VERSION"
	FindingWeakKey          = "TLS-WEAK-KEY"
)

// ExpiringSoon is how close to NotAfter a certificate must be for a
// TLS-EXPIRING-SOON finding.
const ExpiringSoon = 30 * 24 * time.Hour

// tlsPorts are ports where TLS is spoken from the first byte (not STARTTLS).
var tlsPorts = map[int]bool{
	443: true, 465: true, 636: true, 853: true, 989: true, 990: true, 992: true,
	993: true, 994: true, 995: true, 2376: true, 3269: true, 4443: true,
	5061: true, 5986: true, 6443: true, 8443: true, 9443: true, 10443: true,
}

// Inspector inspects TLS on open ports. The zero value is usable.
type Inspector struct {
	// Timeout bounds the connection and the handshake (the scan's --timeout).
	Timeout time.Duration
	// Roots are the trusted roots; nil means the system's.
	Roots *x509.CertPool
	// Now returns the current time; nil means time.Now. Tests fix it.
	Now func() time.Time
	// Identify, if set, is called with the established TLS connection to
	// name the service spoken inside it (for example HTTP over TLS). Its
	// result replaces the plain-text guess when it is more confident.
	Identify func(ctx context.Context, conn net.Conn, port int) *models.Service
}

// Candidate reports whether a port is worth a TLS handshake: a well-known
// TLS port, a port that sent a TLS alert in answer to plain text, or a port
// that stayed silent during service detection (many TLS services wait for
// the client to speak first). Ports with a recognized plain-text service
// are skipped. svc is nil when service detection was off; then only
// well-known TLS ports are tried.
func (in Inspector) Candidate(port int, svc *models.Service) bool {
	switch {
	case tlsPorts[port]:
		return true
	case svc == nil:
		return false
	case svc.Name == "tls":
		return true
	default:
		return svc.Banner == "" && svc.Confidence == models.ConfidenceLow
	}
}

// Inspect handshakes with t.IP:port. It returns nil TLS info (and svc
// unchanged) when the port does not speak TLS. For a hostname target the
// name is sent as SNI and checked against the certificate.
func (in Inspector) Inspect(ctx context.Context, t models.Target, port int, svc *models.Service) (*models.TLSInfo, *models.Service, []models.Finding) {
	timeout := in.Timeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	now := time.Now
	if in.Now != nil {
		now = in.Now
	}

	d := net.Dialer{Timeout: timeout}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(t.IP.String(), strconv.Itoa(port)))
	if err != nil {
		return nil, svc, nil
	}
	defer func() { _ = raw.Close() }()

	serverName := ""
	if isHostname(t) {
		serverName = t.Host
	}
	conn := tls.Client(raw, &tls.Config{
		ServerName: serverName,
		// Inspection, not trust: the chain is verified below.
		InsecureSkipVerify: true,
		// Accept old versions and weak suites so that servers using them can
		// be inspected and reported, rather than failing the handshake.
		MinVersion:   tls.VersionTLS10,
		CipherSuites: allCipherSuites(),
	})
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := conn.HandshakeContext(hctx); err != nil {
		return nil, svc, nil
	}

	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, svc, nil
	}
	info := describe(state, serverName, now(), in.Roots)
	findings := evaluate(t, port, info, state.PeerCertificates[0], now())

	if in.Identify != nil {
		if inner := in.Identify(ctx, conn, port); inner != nil && rank(inner) > rank(svc) {
			if inner.Name == "http" {
				inner.Name = "https"
			}
			svc = inner
		}
	}
	if svc != nil && svc.Name == "unknown" {
		// Nothing more specific is known, but it certainly speaks TLS.
		svc = &models.Service{Name: "tls", Banner: svc.Banner, Confidence: models.ConfidenceMedium}
	}
	return info, svc, findings
}

// describe fills TLSInfo from the handshake and verifies the chain.
func describe(state tls.ConnectionState, serverName string, now time.Time, roots *x509.CertPool) *models.TLSInfo {
	leaf := state.PeerCertificates[0]
	info := &models.TLSInfo{
		Version:            tls.VersionName(state.Version),
		CipherSuite:        tls.CipherSuiteName(state.CipherSuite),
		ServerName:         serverName,
		Subject:            clean(leaf.Subject.String()),
		Issuer:             clean(leaf.Issuer.String()),
		SerialNumber:       clean(leaf.SerialNumber.Text(16)),
		SignatureAlgorithm: leaf.SignatureAlgorithm.String(),
		PublicKey:          publicKey(leaf),
		NotBefore:          leaf.NotBefore.UTC(),
		NotAfter:           leaf.NotAfter.UTC(),
		SelfSigned:         isSelfSigned(leaf),
		Expired:            now.After(leaf.NotAfter),
	}
	for _, n := range leaf.DNSNames {
		info.SANs = append(info.SANs, clean(n))
	}
	for _, ip := range leaf.IPAddresses {
		info.SANs = append(info.SANs, ip.String())
	}

	// Verify the chain at a moment inside the leaf's validity, so that an
	// expired certificate is reported as expired (above) rather than hiding
	// whether its chain is trusted.
	intermediates := x509.NewCertPool()
	for _, c := range state.PeerCertificates[1:] {
		intermediates.AddCert(c)
	}
	at := now
	if at.Before(leaf.NotBefore) || at.After(leaf.NotAfter) {
		at = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	}
	_, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: at})
	info.Verified = err == nil
	if err != nil {
		info.VerifyError = clean(err.Error())
	}

	if serverName != "" {
		match := leaf.VerifyHostname(serverName) == nil
		info.HostnameMatch = &match
	}
	return info
}

// evaluate turns TLSInfo into findings.
func evaluate(t models.Target, port int, info *models.TLSInfo, leaf *x509.Certificate, now time.Time) []models.Finding {
	var out []models.Finding
	add := func(id, severity, title, detail string) {
		out = append(out, models.Finding{ID: id, Title: title, Severity: severity, Detail: detail, Target: t.String(), Port: port})
	}
	const day = "2006-01-02"

	switch {
	case info.Expired:
		add(FindingExpired, models.SeverityHigh, "Certificate has expired",
			fmt.Sprintf("The certificate for %s expired on %s.", info.Subject, info.NotAfter.Format(day)))
	case now.Before(info.NotBefore):
		add(FindingNotYetValid, models.SeverityMedium, "Certificate is not yet valid",
			fmt.Sprintf("The certificate for %s is valid from %s.", info.Subject, info.NotBefore.Format(day)))
	case info.NotAfter.Sub(now) < ExpiringSoon:
		add(FindingExpiringSoon, models.SeverityLow, "Certificate expires soon",
			fmt.Sprintf("The certificate for %s expires on %s.", info.Subject, info.NotAfter.Format(day)))
	}

	switch {
	case info.SelfSigned:
		add(FindingSelfSigned, models.SeverityMedium, "Self-signed certificate",
			"The certificate is signed by its own key, so clients cannot verify the server's identity.")
	case !info.Verified:
		add(FindingUntrusted, models.SeverityMedium, "Certificate chain is not trusted",
			"The chain does not lead to a trusted root: "+info.VerifyError)
	}

	if info.HostnameMatch != nil && !*info.HostnameMatch {
		names := strings.Join(info.SANs, ", ")
		if names == "" {
			names = "no subject alternative names"
		}
		add(FindingHostnameMismatch, models.SeverityMedium, "Certificate does not match the hostname",
			fmt.Sprintf("Connected to %s, but the certificate is for %s.", info.ServerName, names))
	}

	if info.Version == "TLS 1.0" || info.Version == "TLS 1.1" {
		add(FindingWeakVersion, models.SeverityMedium, "Deprecated TLS version negotiated",
			info.Version+" was negotiated; TLS 1.0 and 1.1 are deprecated (RFC 8996).")
	}

	if pub, ok := leaf.PublicKey.(*rsa.PublicKey); ok && pub.N.BitLen() < 2048 {
		add(FindingWeakKey, models.SeverityMedium, "Weak RSA key",
			fmt.Sprintf("The certificate uses a %d-bit RSA key; 2048 bits is the minimum.", pub.N.BitLen()))
	}
	return out
}

// rank orders services by confidence so that the more certain one wins.
func rank(s *models.Service) int {
	if s == nil {
		return 0
	}
	switch s.Confidence {
	case models.ConfidenceHigh:
		return 3
	case models.ConfidenceMedium:
		return 2
	default:
		return 1
	}
}

func isHostname(t models.Target) bool {
	return t.Host != "" && net.ParseIP(t.Host) == nil
}

// isSelfSigned reports whether c names itself as issuer and is signed by its
// own key. CheckSignature is used rather than CheckSignatureFrom because the
// latter also demands the CA flag, which many self-signed server
// certificates lack.
func isSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) &&
		c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
}

func publicKey(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA " + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	default:
		return c.PublicKeyAlgorithm.String()
	}
}

// allCipherSuites returns every suite Go implements, secure ones first.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// clean strips control characters from certificate text (it is chosen by
// whoever made the certificate) and caps its length.
func clean(s string) string {
	const maxField = 256
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > maxField {
		s = strings.ToValidUTF8(s[:maxField], "") + "..."
	}
	return s
}
