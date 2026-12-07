package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/dns"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// noDNS fails every lookup, so tests never touch real DNS.
type noDNS struct{}

var errNoDNS = errors.New("DNS disabled in tests")

func (noDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errNoDNS
}
func (noDNS) LookupMX(context.Context, string) ([]*net.MX, error)  { return nil, errNoDNS }
func (noDNS) LookupNS(context.Context, string) ([]*net.NS, error)  { return nil, errNoDNS }
func (noDNS) LookupTXT(context.Context, string) ([]string, error)  { return nil, errNoDNS }
func (noDNS) LookupAddr(context.Context, string) ([]string, error) { return nil, errNoDNS }

// labDNS knows one name, lab.test, which points at loopback.
type labDNS struct{}

func (labDNS) LookupNetIP(_ context.Context, network, host string) ([]netip.Addr, error) {
	if host == "lab.test" && network != "ip6" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}
func (labDNS) LookupMX(context.Context, string) ([]*net.MX, error) {
	return []*net.MX{{Host: "mail.lab.test.", Pref: 10}}, nil
}
func (labDNS) LookupNS(context.Context, string) ([]*net.NS, error) { return nil, nil }
func (labDNS) LookupTXT(context.Context, string) ([]string, error) {
	return []string{"v=spf1 -all"}, nil
}
func (labDNS) LookupAddr(context.Context, string) ([]string, error) {
	return []string{"localhost."}, nil
}

func writeScope(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// localPorts returns one port with a listener on 127.0.0.1 and one that is
// free (closed). Only loopback is ever dialed in these tests.
func localPorts(t *testing.T) (open, closed int) {
	t.Helper()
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
			_ = c.Close()
		}
	}()
	free, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed = free.Addr().(*net.TCPAddr).Port
	_ = free.Close()
	return ln.Addr().(*net.TCPAddr).Port, closed
}

func runCLI(ctx context.Context, args ...string) (code int, stdout, stderr string) {
	return runCLIWith(ctx, noDNS{}, args...)
}

func runCLIWith(ctx context.Context, res dns.Resolver, args ...string) (code int, stdout, stderr string) {
	var out, errb bytes.Buffer
	code = run(ctx, args, &out, &errb, res)
	return code, out.String(), errb.String()
}

func TestRunExitCodes(t *testing.T) {
	scopeFile := writeScope(t, "allow: [127.0.0.1, 10.0.0.0/30]\n")

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{name: "out of scope", args: []string{"scan", "--scope-file", scopeFile, "--targets", "127.0.0.1,8.8.8.8"},
			wantCode: exitOutOfScope, wantStderr: "8.8.8.8"},
		{name: "no scope file", args: []string{"scan", "--targets", "127.0.0.1"},
			wantCode: exitUsage, wantStderr: "no scope file"},
		{name: "missing scope file", args: []string{"scan", "--scope-file", filepath.Join(t.TempDir(), "nope.yaml"), "--targets", "127.0.0.1"},
			wantCode: exitUsage, wantStderr: "open scope file"},
		{name: "bad ports", args: []string{"scan", "--scope-file", scopeFile, "--targets", "127.0.0.1", "--ports", "0-10"},
			wantCode: exitUsage, wantStderr: "--ports"},
		{name: "html not yet", args: []string{"scan", "--scope-file", scopeFile, "--targets", "127.0.0.1", "--format", "html"},
			wantCode: exitUsage, wantStderr: "milestone 6"},
		{name: "unknown flag", args: []string{"scan", "--bogus"},
			wantCode: exitUsage, wantStderr: "unknown flag"},
		{name: "bad duration", args: []string{"scan", "--timeout", "soon"},
			wantCode: exitUsage, wantStderr: "invalid argument"},
		{name: "positional target", args: []string{"scan", "--scope-file", scopeFile, "127.0.0.1"},
			wantCode: exitUsage, wantStderr: "pass targets with --targets"},
		{name: "unresolvable host", args: []string{"scan", "--scope-file", scopeFile, "--targets", "nope.example"},
			wantCode: exitError, wantStderr: "could not resolve"},
		{name: "bad output path", args: []string{"scan", "--scope-file", scopeFile, "--targets", "127.0.0.1",
			"-o", filepath.Join(t.TempDir(), "missing-dir", "r.json")},
			wantCode: exitError, wantStderr: "open report file"},
		{name: "version", args: []string{"--version"}, wantCode: exitOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCLI(context.Background(), tc.args...)
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, tc.wantCode, stderr)
			}
			if !strings.Contains(stderr, tc.wantStderr) {
				t.Errorf("stderr does not contain %q:\n%s", tc.wantStderr, stderr)
			}
		})
	}
}

func decodeReport(t *testing.T, data string) models.ScanReport {
	t.Helper()
	var rep models.ScanReport
	if err := json.Unmarshal([]byte(data), &rep); err != nil {
		t.Fatalf("report is not valid JSON: %v\n%s", err, data)
	}
	return rep
}

func TestScanLocalhost(t *testing.T) {
	open, closed := localPorts(t)
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")
	ports := strconv.Itoa(open) + "," + strconv.Itoa(closed)

	code, stdout, stderr := runCLI(context.Background(),
		"scan", "--scope-file", scopeFile, "-t", "127.0.0.1", "-p", ports, "--rate", "1000")
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	if !strings.Contains(stderr, "1 open, 1 closed, 0 filtered") {
		t.Errorf("summary missing from stderr:\n%s", stderr)
	}

	rep := decodeReport(t, stdout)
	if rep.SchemaVersion != models.SchemaVersion || rep.Tool != "netrecon" || rep.Interrupted {
		t.Errorf("report header wrong: %+v", rep)
	}
	if len(rep.Results) != 1 || rep.Results[0].Port != open || rep.Results[0].State != models.StateOpen {
		t.Errorf("results = %+v, want only port %d open", rep.Results, open)
	}
	if len(rep.Hosts) != 1 || !rep.Hosts[0].Reachable {
		t.Errorf("hosts = %+v, want 127.0.0.1 reachable", rep.Hosts)
	}
}

func TestScanAllWritesFile(t *testing.T) {
	open, closed := localPorts(t)
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")
	out := filepath.Join(t.TempDir(), "report.json")

	code, stdout, stderr := runCLI(context.Background(), "scan", "--scope-file", scopeFile, "-t", "127.0.0.1",
		"-p", strconv.Itoa(open)+","+strconv.Itoa(closed), "--rate", "1000", "--all", "-o", out)
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout should be empty when -o is set, got %q", stdout)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	rep := decodeReport(t, string(data))
	states := map[int]string{}
	for _, r := range rep.Results {
		states[r.Port] = r.State
	}
	if states[open] != models.StateOpen || states[closed] != models.StateClosed {
		t.Errorf("states = %v, want %d open and %d closed", states, open, closed)
	}
}

func TestScanInterrupted(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // as if Ctrl-C arrived before the first probe
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")

	code, stdout, stderr := runCLI(ctx, "scan", "--scope-file", scopeFile, "-t", "127.0.0.1", "-p", "1-10")
	if code != exitInterrupted {
		t.Errorf("exit code = %d, want %d\nstderr: %s", code, exitInterrupted, stderr)
	}
	if rep := decodeReport(t, stdout); !rep.Interrupted {
		t.Error("partial report is not marked interrupted")
	}
}

// sshPort starts a fake SSH server on 127.0.0.1 that sends a greeting to
// every connection and returns its port.
func sshPort(t *testing.T) int {
	t.Helper()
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
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5\r\n"))
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestScanIdentifiesServices(t *testing.T) {
	port := strconv.Itoa(sshPort(t))
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")

	tests := []struct {
		name        string
		extra       []string
		wantService bool
	}{
		{"service detection on", nil, true},
		{"--no-service", []string{"--no-service"}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			args := append([]string{"scan", "--scope-file", scopeFile, "-t", "127.0.0.1", "-p", port, "--rate", "1000"}, tc.extra...)
			code, stdout, stderr := runCLI(context.Background(), args...)
			if code != exitOK {
				t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
			}
			rep := decodeReport(t, stdout)
			if len(rep.Results) != 1 {
				t.Fatalf("results = %+v, want one open port", rep.Results)
			}
			svc := rep.Results[0].Service
			if !tc.wantService {
				if svc != nil {
					t.Errorf("service = %+v, want none with --no-service", svc)
				}
				return
			}
			if svc == nil || svc.Name != "ssh" || svc.Product != "OpenSSH" || svc.Version != "9.6p1" || svc.Confidence != "high" {
				t.Errorf("service = %+v, want OpenSSH 9.6p1 (high)", svc)
			}
			if !strings.Contains(stderr, port+"/tcp") || !strings.Contains(stderr, "OpenSSH 9.6p1") {
				t.Errorf("summary does not show the service:\n%s", stderr)
			}
		})
	}
}

func TestScanDNS(t *testing.T) {
	open, _ := localPorts(t)
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")
	base := []string{"scan", "--scope-file", scopeFile, "-t", "lab.test", "-p", strconv.Itoa(open), "--rate", "1000", "--no-service"}

	code, stdout, stderr := runCLIWith(context.Background(), labDNS{}, base...)
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	rep := decodeReport(t, stdout)
	want := []models.DNSRecord{
		{Type: "A", Value: "127.0.0.1"},
		{Type: "MX", Value: "10 mail.lab.test."},
		{Type: "TXT", Value: "v=spf1 -all"},
		{Type: "PTR", Name: "127.0.0.1", Value: "localhost."},
	}
	if got := rep.DNS["lab.test"]; !slices.Equal(got, want) {
		t.Errorf("DNS[lab.test] = %v, want %v", got, want)
	}
	if !strings.Contains(stderr, "DNS lab.test:") || !strings.Contains(stderr, "MX   10 mail.lab.test.") {
		t.Errorf("summary does not show DNS records:\n%s", stderr)
	}

	code, stdout, stderr = runCLIWith(context.Background(), labDNS{}, append(base, "--no-dns")...)
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	if rep := decodeReport(t, stdout); rep.DNS != nil {
		t.Errorf("DNS = %v, want none with --no-dns", rep.DNS)
	}
}

func TestScanIPTargetSkipsDNS(t *testing.T) {
	open, _ := localPorts(t)
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")
	code, stdout, stderr := runCLIWith(context.Background(), labDNS{},
		"scan", "--scope-file", scopeFile, "-t", "127.0.0.1", "-p", strconv.Itoa(open), "--rate", "1000", "--no-service")
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	if rep := decodeReport(t, stdout); rep.DNS != nil {
		t.Errorf("DNS = %v, want no lookups for an IP target", rep.DNS)
	}
}

func TestIsLocalhost(t *testing.T) {
	for host, want := range map[string]bool{
		"localhost": true, "LOCALHOST.": true, "app.localhost": true,
		"lab.test": false, "localhost.example.com": false, "notlocalhost": false,
	} {
		if got := isLocalhost(host); got != want {
			t.Errorf("isLocalhost(%q) = %v, want %v", host, got, want)
		}
	}
}
