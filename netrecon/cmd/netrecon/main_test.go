package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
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

func TestRunExitCodes(t *testing.T) {
	scopeFile := writeScope(t, "allow: [127.0.0.1, 10.0.0.0/30]\n")

	tests := []struct {
		name       string
		args       []string
		wantCode   int
		wantStderr string
	}{
		{name: "in scope", args: []string{"scan", "--scope-file", scopeFile, "--targets", "127.0.0.1", "--ports", "22,80"},
			wantCode: exitOK, wantStderr: "1 target(s) x 2 port(s)"},
		{name: "cidr in scope", args: []string{"scan", "--scope-file", scopeFile, "-t", "10.0.0.0/30", "-p", "1-1024"},
			wantCode: exitOK, wantStderr: "4 target(s) x 1024 port(s)"},
		{name: "out of scope", args: []string{"scan", "--scope-file", scopeFile, "--targets", "127.0.0.1,8.8.8.8"},
			wantCode: exitOutOfScope, wantStderr: "8.8.8.8"},
		{name: "no scope file", args: []string{"scan", "--targets", "127.0.0.1"},
			wantCode: exitUsage, wantStderr: "no scope file"},
		{name: "missing scope file", args: []string{"scan", "--scope-file", filepath.Join(t.TempDir(), "nope.yaml"), "--targets", "127.0.0.1"},
			wantCode: exitUsage, wantStderr: "open scope file"},
		{name: "bad ports", args: []string{"scan", "--scope-file", scopeFile, "--targets", "127.0.0.1", "--ports", "0-10"},
			wantCode: exitUsage, wantStderr: "--ports"},
		{name: "unknown flag", args: []string{"scan", "--bogus"},
			wantCode: exitUsage, wantStderr: "unknown flag"},
		{name: "bad duration", args: []string{"scan", "--timeout", "soon"},
			wantCode: exitUsage, wantStderr: "invalid argument"},
		{name: "positional target", args: []string{"scan", "--scope-file", scopeFile, "127.0.0.1"},
			wantCode: exitUsage, wantStderr: "pass targets with --targets"},
		{name: "unresolvable host", args: []string{"scan", "--scope-file", scopeFile, "--targets", "nope.example"},
			wantCode: exitError, wantStderr: "could not resolve"},
		{name: "version", args: []string{"--version"}, wantCode: exitOK},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), tc.args, &stdout, &stderr, noDNS{})
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d\nstderr: %s", code, tc.wantCode, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Errorf("stderr does not contain %q:\n%s", tc.wantStderr, stderr.String())
			}
		})
	}
}
