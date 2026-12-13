package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/corpus"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
)

func corpusDir(t *testing.T) (string, corpus.Corpus) {
	t.Helper()
	dir := t.TempDir()
	c := corpus.Default()
	if err := c.Write(dir); err != nil {
		t.Fatal(err)
	}
	return dir, c
}

func TestScanCorpus(t *testing.T) {
	dir, c := corpusDir(t)
	code, out, errOut := runCLI(t, "scan", "--no-git", dir)
	if code != exitFindings {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	t.Logf("stdout:\n%s\nstderr:\n%s", out, errOut)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) < len(c.Secrets) {
		t.Errorf("%d lines for %d secrets", len(lines), len(c.Secrets))
	}
	if !strings.Contains(out, ".env:4:19  high      aws-access-key-id") {
		t.Errorf("line format changed:\n%s", out)
	}
	if !strings.Contains(errOut, fmt.Sprintf("in %d files", len(c.Files))) || !strings.Contains(errOut, "critical") {
		t.Errorf("summary: %s", errOut)
	}
	for _, s := range c.Secrets {
		for _, part := range strings.Split(s.Value, "\n") {
			if len(part) >= 8 && (strings.Contains(out, part) || strings.Contains(errOut, part)) {
				t.Errorf("%s secret from %s printed", s.RuleID, s.Path)
			}
		}
	}
}

func TestScanCleanDirectoryExitsZero(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "scan", "--no-git", dir)
	if code != exitOK || out != "" || !strings.HasPrefix(errOut, "0 findings in 1 file (13 bytes)") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, _, errOut = runCLI(t, "scan", "-q", "--no-git", dir)
	if code != exitOK || errOut != "" {
		t.Errorf("quiet: exit %d, stderr %q", code, errOut)
	}
}

func TestScanFlags(t *testing.T) {
	dir, _ := corpusDir(t)
	code, out, errOut := runCLI(t, "scan", "--no-git", "--exclude", "deploy/", "--exclude", "*.py", "--max-file-size", "250b", dir)
	// Left: .env and docker-compose.yml (the only files with findings under
	// 250 bytes); deploy/ and *.py excluded, the rest too large.
	if code != exitFindings || strings.Contains(out, "deploy/") || strings.Contains(out, ".py:") ||
		!strings.Contains(out, ".env:") || strings.Contains(out, "README.md") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if !strings.Contains(errOut, "excluded") || !strings.Contains(errOut, "too-large") {
		t.Errorf("skips not reported: %s", errOut)
	}
}

func TestScanUsageErrors(t *testing.T) {
	for _, args := range [][]string{
		{"scan", "a", "b"},
		{"scan", "--max-file-size", "lots"},
		{"scan", "--max-file-size", "0"},
		{"scan", "--no-such-flag"},
	} {
		if code, _, errOut := runCLI(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d, %s", args, code, errOut)
		}
	}
	code, _, errOut := runCLI(t, "scan", filepath.Join(t.TempDir(), "missing"))
	if code != exitScanError || !strings.Contains(errOut, "missing") {
		t.Errorf("missing path: exit %d, %s", code, errOut)
	}
}

func TestParseSize(t *testing.T) {
	tests := []struct {
		in   string
		want int64
	}{{"1", 1}, {"512KB", 512000}, {"1MiB", 1 << 20}, {"2m", 2 << 20}, {" 3 kib ", 3072}, {"10b", 10}}
	for _, tt := range tests {
		if got, err := parseSize(tt.in); err != nil || got != tt.want {
			t.Errorf("parseSize(%q) = %d, %v", tt.in, got, err)
		}
	}
	for _, bad := range []string{"", "-1", "1.5MB", "MB", "9999999999GiB"} {
		if _, err := parseSize(bad); err == nil {
			t.Errorf("parseSize(%q) accepted", bad)
		}
	}
}

func TestPrintableAndHumanBytes(t *testing.T) {
	if got := printable("a\x1b[31mb\nc"); got != "a?[31mb?c" {
		t.Errorf("printable: %q", got)
	}
	for n, want := range map[int64]string{1: "1 byte", 900: "900 bytes", 2048: "2.0 KiB", 3 << 20: "3.0 MiB", 5 << 30: "5.0 GiB"} {
		if got := humanBytes(n); got != want {
			t.Errorf("humanBytes(%d) = %q", n, got)
		}
	}
}

func TestRulesCommand(t *testing.T) {
	code, out, _ := runCLI(t, "rules")
	if code != exitOK || !strings.HasPrefix(out, "ID ") || !strings.Contains(out, "github-pat") {
		t.Errorf("exit %d\n%s", code, out)
	}
	if n := strings.Count(out, "\n"); n != len(rules.Builtin())+1 {
		t.Errorf("%d lines", n)
	}
}

// TestRulesDocIsCurrent fails when docs/rules.md is stale; regenerate it
// with: go run ./cmd/gitleakguard rules --markdown > docs/rules.md
func TestRulesDocIsCurrent(t *testing.T) {
	code, out, _ := runCLI(t, "rules", "--markdown")
	if code != exitOK {
		t.Fatal(code)
	}
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "rules.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(doc), "\r\n", "\n") != out {
		t.Error("docs/rules.md is out of date: go run ./cmd/gitleakguard rules --markdown > docs/rules.md")
	}
}
