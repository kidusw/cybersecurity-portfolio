package main

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestScanHTMLAndReportCommand(t *testing.T) {
	open, _ := localPorts(t)
	scopeFile := writeScope(t, "allow: [127.0.0.1]\n")
	dir := t.TempDir()
	jsonPath := filepath.Join(dir, "scan.json")
	ports := strconv.Itoa(open)

	// scan --format html straight to stdout
	code, stdout, stderr := runCLI(context.Background(),
		"scan", "--scope-file", scopeFile, "-t", "127.0.0.1", "-p", ports, "--rate", "1000", "--no-service", "--format", "html")
	if code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	if !strings.HasPrefix(stdout, "<!DOCTYPE html>") || !strings.Contains(stdout, ports+"/tcp") {
		t.Errorf("scan --format html did not write an HTML report with port %s", ports)
	}

	// scan to JSON, then render it with `report`
	if code, _, stderr := runCLI(context.Background(),
		"scan", "--scope-file", scopeFile, "-t", "127.0.0.1", "-p", ports, "--rate", "1000", "--no-service", "-o", jsonPath); code != exitOK {
		t.Fatalf("exit code = %d\nstderr: %s", code, stderr)
	}
	htmlPath := filepath.Join(dir, "scan.html")
	if code, _, stderr := runCLI(context.Background(), "report", "--input", jsonPath, "-o", htmlPath); code != exitOK {
		t.Fatalf("report exit code = %d\nstderr: %s", code, stderr)
	}
	page, err := os.ReadFile(htmlPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), ports+"/tcp") {
		t.Errorf("rendered HTML does not list port %s", ports)
	}
}

func TestReportCommandErrors(t *testing.T) {
	dir := t.TempDir()
	notReport := filepath.Join(dir, "other.json")
	if err := os.WriteFile(notReport, []byte(`{"tool":"something-else","schema_version":"1"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	garbage := filepath.Join(dir, "garbage.json")
	if err := os.WriteFile(garbage, []byte("not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no input", []string{"report"}, "no input"},
		{"missing file", []string{"report", "-i", filepath.Join(dir, "nope.json")}, "open input"},
		{"not JSON", []string{"report", "-i", garbage}, "is not a JSON report"},
		{"other tool", []string{"report", "-i", notReport}, "is not a NetRecon"},
		{"bad format", []string{"report", "-i", notReport, "--format", "pdf"}, "--format"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			code, _, stderr := runCLI(context.Background(), tc.args...)
			if code != exitUsage || !strings.Contains(stderr, tc.want) {
				t.Errorf("exit %d, stderr %q; want %d containing %q", code, stderr, exitUsage, tc.want)
			}
		})
	}
}
