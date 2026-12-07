package service

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// matcher recognizes one protocol. It returns nil when the data is not that
// protocol. Data comes from the scanned host and is untrusted: matchers only
// read it, and every string they put in a Service goes through clean.
type matcher func(port int, data []byte) *models.Service

// signatures is tried in order; the first match wins. Binary protocols come
// first so a text regex never sees a MySQL packet.
var signatures = []matcher{
	matchTLSAlert,
	matchMySQL,
	matchSSH,
	matchHTTP,
	matchRedis,
	matchSMTP,
	matchFTP,
	matchGeneric220,
}

// Match identifies a service from what it sent (and, for HTTP and Redis,
// from its reply to NetRecon's probe). With no data, or data no signature
// recognizes, it falls back to a low-confidence guess from the port number,
// keeping the banner.
func Match(port int, data []byte) *models.Service {
	if len(data) > 0 {
		for _, m := range signatures {
			if s := m(port, data); s != nil {
				if s.Banner == "" {
					s.Banner = Sanitize(data)
				}
				return s
			}
		}
	}
	s := Guess(port)
	s.Banner = Sanitize(data)
	return s
}

// Guess returns a low-confidence Service named after the port's usual
// service, or "unknown".
func Guess(port int) *models.Service {
	name, ok := portNames[port]
	if !ok {
		name = "unknown"
	}
	return &models.Service{Name: name, Confidence: models.ConfidenceLow}
}

// --- TLS -------------------------------------------------------------------

// matchTLSAlert recognizes a TLS alert record (content type 21, version
// 3.x), which is what many TLS servers send back when they receive plain
// text such as NetRecon's HTTP probe. tlsinspect then handshakes properly.
func matchTLSAlert(_ int, data []byte) *models.Service {
	if len(data) < 5 || data[0] != 0x15 || data[1] != 0x03 || data[2] > 0x04 {
		return nil
	}
	return &models.Service{Name: "tls", Banner: "TLS alert", Confidence: models.ConfidenceMedium}
}

// --- SSH -------------------------------------------------------------------

// RFC 4253 §4.2: "SSH-protoversion-softwareversion SP comments CR LF".
var reSSH = regexp.MustCompile(`^SSH-([0-9.]+)-(\S+)`)

func matchSSH(_ int, data []byte) *models.Service {
	m := reSSH.FindSubmatch(data)
	if m == nil {
		return nil
	}
	// Software is usually product_version: OpenSSH_9.6p1, dropbear_2022.83.
	product, version, _ := strings.Cut(string(m[2]), "_")
	return &models.Service{
		Name:       "ssh",
		Product:    clean(product),
		Version:    clean(version),
		Banner:     Sanitize(firstLine(data)),
		Confidence: models.ConfidenceHigh,
	}
}

// --- HTTP ------------------------------------------------------------------

var (
	reHTTPStatus = regexp.MustCompile(`^HTTP/[0-9.]+ [1-5][0-9]{2}`)
	reServer     = regexp.MustCompile(`(?im)^Server:[ \t]*([^\r\n]+)`)
)

func matchHTTP(_ int, data []byte) *models.Service {
	if !reHTTPStatus.Match(data) {
		return nil
	}
	s := &models.Service{Name: "http", Banner: Sanitize(firstLine(data)), Confidence: models.ConfidenceHigh}
	if m := reServer.FindSubmatch(data); m != nil {
		server := strings.TrimSpace(string(m[1]))
		s.Banner += " | Server: " + Sanitize([]byte(server))
		// "nginx/1.27.0", "Apache/2.4.62 (Debian)", "Microsoft-IIS/10.0".
		token, _, _ := strings.Cut(server, " ")
		product, version, _ := strings.Cut(token, "/")
		s.Product, s.Version = clean(product), clean(version)
	}
	return s
}

// --- Redis -----------------------------------------------------------------

func matchRedis(_ int, data []byte) *models.Service {
	line := firstLine(data)
	switch {
	case bytes.HasPrefix(line, []byte("+PONG")),
		bytes.HasPrefix(line, []byte("-NOAUTH")),
		bytes.HasPrefix(line, []byte("-DENIED Redis")):
		return &models.Service{Name: "redis", Product: "Redis", Confidence: models.ConfidenceHigh}
	}
	return nil
}

// --- SMTP and FTP ----------------------------------------------------------

// product pulls a product name and, if group 1 matched, a version out of a
// greeting.
type product struct {
	re   *regexp.Regexp
	name string
}

var (
	reSMTP = regexp.MustCompile(`(?i)^220[ -].*\bE?SMTP\b`)
	reFTP  = regexp.MustCompile(`(?i)^220[ -].*\bFTP`)
	re220  = regexp.MustCompile(`^220[ -]`)

	smtpProducts = []product{
		{regexp.MustCompile(`\bPostfix\b`), "Postfix"},
		{regexp.MustCompile(`(?i)\bExim ([0-9][\w.]*)`), "Exim"},
		{regexp.MustCompile(`(?i)\bSendmail ([0-9][\w./-]*)`), "Sendmail"},
		{regexp.MustCompile(`(?i)\bOpenSMTPD\b`), "OpenSMTPD"},
		{regexp.MustCompile(`Microsoft ESMTP MAIL Service(?:, Version: ([0-9][\w.]*))?`), "Microsoft ESMTP"},
	}
	ftpProducts = []product{
		{regexp.MustCompile(`(?i)\bvsFTPd ([0-9][\w.]*)`), "vsftpd"},
		{regexp.MustCompile(`(?i)\bProFTPD ([0-9][\w.]*)`), "ProFTPD"},
		{regexp.MustCompile(`(?i)\bPure-FTPd\b`), "Pure-FTPd"},
		{regexp.MustCompile(`(?i)FileZilla Server(?: version)? ([0-9][\w.-]*)`), "FileZilla Server"},
		{regexp.MustCompile(`Microsoft FTP Service`), "Microsoft ftpd"},
	}
)

func matchSMTP(_ int, data []byte) *models.Service {
	if !reSMTP.Match(data) {
		return nil
	}
	return withProduct(&models.Service{Name: "smtp"}, data, smtpProducts)
}

func matchFTP(_ int, data []byte) *models.Service {
	if !re220.Match(data) {
		return nil
	}
	// Product names often embed "FTP" mid-word (vsFTPd, ProFTPD) or omit it
	// (FileZilla Server), so try them before the generic check.
	s := withProduct(&models.Service{Name: "ftp"}, data, ftpProducts)
	if s.Product == "" && !reFTP.Match(data) {
		return nil
	}
	return s
}

// matchGeneric220 handles a bare "220" greeting that names neither FTP nor
// SMTP. Both protocols use it, so the port decides, with medium confidence.
func matchGeneric220(port int, data []byte) *models.Service {
	if !re220.Match(data) {
		return nil
	}
	switch port {
	case 21, 2121:
		return &models.Service{Name: "ftp", Confidence: models.ConfidenceMedium}
	case 25, 465, 587, 2525:
		return &models.Service{Name: "smtp", Confidence: models.ConfidenceMedium}
	}
	return nil
}

// withProduct fills Product and Version from the first product pattern that
// matches. High confidence if one did, medium if only the protocol matched.
func withProduct(s *models.Service, data []byte, products []product) *models.Service {
	s.Confidence = models.ConfidenceMedium
	for _, p := range products {
		if m := p.re.FindSubmatch(data); m != nil {
			s.Product = p.name
			if len(m) > 1 {
				s.Version = clean(string(m[1]))
			}
			s.Confidence = models.ConfidenceHigh
			break
		}
	}
	return s
}

// --- MySQL / MariaDB -------------------------------------------------------

// matchMySQL parses the server's first packet: a 3-byte little-endian
// payload length, sequence id 0, then either a v10 handshake (0x0a followed
// by a NUL-terminated server version) or an error packet (0xff), which is
// what a server sends to a host it will not talk to.
func matchMySQL(_ int, data []byte) *models.Service {
	if len(data) < 5 || data[3] != 0 {
		return nil
	}
	plen := int(data[0]) | int(data[1])<<8 | int(data[2])<<16
	if plen < 1 || plen > 1<<16 { // a greeting is never this big
		return nil
	}
	payload := data[4:min(len(data), 4+plen)]

	switch payload[0] {
	case 0x0a:
		end := bytes.IndexByte(payload[1:], 0)
		if end < 1 {
			return nil
		}
		raw := string(payload[1 : 1+end])
		if !isPrintable(raw) || raw[0] < '0' || raw[0] > '9' {
			return nil
		}
		s := &models.Service{Name: "mysql", Product: "MySQL", Banner: clean(raw), Confidence: models.ConfidenceHigh}
		// MariaDB prefixes "5.5.5-" for old clients: 5.5.5-10.11.6-MariaDB-1.
		v := strings.TrimPrefix(raw, "5.5.5-")
		if strings.Contains(v, "MariaDB") {
			s.Product = "MariaDB"
		}
		v, _, _ = strings.Cut(v, "-")
		s.Version = clean(v)
		return s
	case 0xff:
		// error code (2 bytes), optional "#" + 5-byte SQL state, message.
		if len(payload) < 4 {
			return nil
		}
		msg := payload[3:]
		if len(msg) > 6 && msg[0] == '#' {
			msg = msg[6:]
		}
		if !isPrintable(string(msg)) {
			return nil
		}
		return &models.Service{Name: "mysql", Banner: Sanitize(msg), Confidence: models.ConfidenceMedium}
	}
	return nil
}

// --- helpers ---------------------------------------------------------------

func firstLine(data []byte) []byte {
	if i := bytes.IndexAny(data, "\r\n"); i >= 0 {
		return data[:i]
	}
	return data
}

func isPrintable(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			return false
		}
	}
	return true
}

// clean sanitizes a short field such as a product or version.
func clean(s string) string {
	const maxField = 64
	out := Sanitize([]byte(s))
	if len(out) > maxField {
		out = out[:maxField]
	}
	return out
}

// portNames maps common ports to their usual service names (the IANA name
// where there is one), for guesses.
var portNames = map[int]string{
	21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http",
	110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap",
	443: "https", 445: "microsoft-ds", 465: "smtps", 587: "submission",
	993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle", 2049: "nfs",
	3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql", 5900: "vnc",
	6379: "redis", 8000: "http-alt", 8080: "http-alt", 8443: "https-alt",
	9200: "elasticsearch", 11211: "memcache", 27017: "mongodb",
}
