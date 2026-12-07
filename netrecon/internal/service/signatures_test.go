package service

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// fixtureDir holds banner fixtures, written by testdata/gen_banners.py.
var fixtureDir = filepath.Join("..", "..", "testdata", "banners")

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(fixtureDir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestMatchFixtures(t *testing.T) {
	tests := []struct {
		fixture    string
		port       int
		name       string
		product    string
		version    string
		confidence string
		banner     string // substring the banner must contain
	}{
		{"ssh_openssh.txt", 22, "ssh", "OpenSSH", "9.6p1", "high", "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"},
		{"ssh_dropbear.txt", 2222, "ssh", "dropbear", "2022.83", "high", "dropbear"},
		{"ssh_escape.txt", 22, "ssh", "Evil ]0;pwned", "1.0", "high", "Evil ]0;pwned"},
		{"ftp_vsftpd.txt", 21, "ftp", "vsftpd", "3.0.5", "high", "220 (vsFTPd 3.0.5)"},
		{"ftp_proftpd.txt", 21, "ftp", "ProFTPD", "1.3.8", "high", "ProFTPD"},
		{"ftp_filezilla.txt", 21, "ftp", "FileZilla Server", "1.8.2", "high", "220 Please visit"},
		{"ftp_bare.txt", 21, "ftp", "", "", "medium", "220 Service ready"},
		{"ftp_bare.txt", 25, "smtp", "", "", "medium", "220 Service ready"},
		{"ftp_bare.txt", 4444, "unknown", "", "", "low", "220 Service ready"},
		{"smtp_postfix.txt", 25, "smtp", "Postfix", "", "high", "ESMTP Postfix"},
		{"smtp_exim.txt", 25, "smtp", "Exim", "4.97", "high", "Exim 4.97"},
		{"smtp_unknown.txt", 2525, "smtp", "", "", "medium", "ESMTP ready"},
		{"http_nginx.txt", 80, "http", "nginx", "1.27.3", "high", "HTTP/1.1 200 OK | Server: nginx/1.27.3"},
		{"http_apache.txt", 8080, "http", "Apache", "2.4.62", "high", "Server: Apache/2.4.62 (Debian)"},
		{"http_noserver.txt", 8000, "http", "", "", "high", "HTTP/1.0 404 Not Found"},
		{"redis_pong.txt", 6379, "redis", "Redis", "", "high", "+PONG"},
		{"redis_noauth.txt", 6379, "redis", "Redis", "", "high", "-NOAUTH"},
		{"redis_denied.txt", 6379, "redis", "Redis", "", "high", "protected mode"},
		{"mysql_8.bin", 3306, "mysql", "MySQL", "8.4.3", "high", "8.4.3"},
		{"mariadb_10.bin", 3306, "mysql", "MariaDB", "10.11.6", "high", "5.5.5-10.11.6-MariaDB-0+deb12u1"},
		{"mysql_host_blocked.bin", 3306, "mysql", "", "", "medium", "is not allowed to connect"},
		{"tls_alert.bin", 8080, "tls", "", "", "medium", "TLS alert"},
		{"unknown_escape.bin", 9999, "unknown", "", "", "low", "[31mhello world"},
		{"unknown_escape.bin", 6379, "redis", "", "", "low", "[31mhello world"}, // port guess only
	}
	for _, tc := range tests {
		t.Run(tc.fixture+"/"+tc.name, func(t *testing.T) {
			got := Match(tc.port, readFixture(t, tc.fixture))
			want := models.Service{Name: tc.name, Product: tc.product, Version: tc.version, Confidence: tc.confidence}
			if got.Name != want.Name || got.Product != want.Product || got.Version != want.Version || got.Confidence != want.Confidence {
				t.Errorf("Match = %+v\nwant  %+v", *got, want)
			}
			if !strings.Contains(got.Banner, tc.banner) {
				t.Errorf("banner %q does not contain %q", got.Banner, tc.banner)
			}
			assertPrintable(t, got)
		})
	}
}

func TestMatchNoData(t *testing.T) {
	tests := []struct {
		port int
		name string
	}{
		{22, "ssh"},
		{3306, "mysql"},
		{8443, "https-alt"},
		{40000, "unknown"},
	}
	for _, tc := range tests {
		got := Match(tc.port, nil)
		if got.Name != tc.name || got.Confidence != models.ConfidenceLow || got.Banner != "" {
			t.Errorf("Match(%d, nil) = %+v, want low-confidence %q with no banner", tc.port, *got, tc.name)
		}
	}
}

func TestMatchRejectsLookalikes(t *testing.T) {
	tests := []struct {
		name string
		data string
		not  string
	}{
		{"SSH not at start", "hello SSH-2.0-OpenSSH_9.6\r\n", "ssh"},
		{"HTTP not at start", "xHTTP/1.1 200 OK\r\n", "http"},
		{"bad HTTP status", "HTTP/1.1 999 Nope\r\n", "http"},
		{"MySQL wrong sequence", "\x05\x00\x00\x01\x0a8.0\x00", "mysql"},
		{"MySQL non-numeric version", "\x06\x00\x00\x00\x0aabc\x00x", "mysql"},
		{"MySQL truncated", "\x05\x00\x00", "mysql"},
		{"Redis-like text", "PONG\r\n", "redis"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Match(40000, []byte(tc.data)); got.Name == tc.not {
				t.Errorf("Match = %+v, should not be %s", *got, tc.not)
			}
		})
	}
}

func TestSanitize(t *testing.T) {
	tests := []struct {
		in, want string
	}{
		{"", ""},
		{"  plain banner \r\n", "plain banner"},
		{"a\x1b[2Jb", "a [2Jb"},
		{"tab\tand\r\nnewline", "tab and newline"},
		{"caf\xc3\xa9 \xff\x00 ok", "caf ok"},
		{strings.Repeat("x", MaxBanner+10), strings.Repeat("x", MaxBanner) + "..."},
	}
	for _, tc := range tests {
		if got := Sanitize([]byte(tc.in)); got != tc.want {
			t.Errorf("Sanitize(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// FuzzMatch checks that no input panics Match or gets a raw byte from the
// target into a report field. `go test` runs the seeds; run
// `go test -fuzz FuzzMatch ./internal/service` to search further.
func FuzzMatch(f *testing.F) {
	entries, err := os.ReadDir(fixtureDir)
	if err != nil {
		f.Fatal(err)
	}
	for _, e := range entries {
		f.Add(22, readFixture(f, e.Name()))
	}
	f.Fuzz(func(t *testing.T, port int, data []byte) {
		assertPrintable(t, Match(port, data))
	})
}

func assertPrintable(t *testing.T, s *models.Service) {
	t.Helper()
	for _, field := range []string{s.Name, s.Product, s.Version, s.Banner, s.Confidence} {
		for i := 0; i < len(field); i++ {
			if c := field[i]; c < 0x20 || c > 0x7e {
				t.Fatalf("service field %q contains byte %#x", field, c)
			}
		}
	}
	if len(s.Banner) > MaxBanner+3 {
		t.Fatalf("banner is %d bytes, want at most %d", len(s.Banner), MaxBanner+3)
	}
}
