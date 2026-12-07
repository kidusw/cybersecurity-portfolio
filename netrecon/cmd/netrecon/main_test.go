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
	"strconv"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

type noDNS struct{}

func (noDNS) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return nil, errors.New("DNS disabled in tests")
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
	var out, errb bytes.Buffer
	code = run(ctx, args, &out, &errb, noDNS{})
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
