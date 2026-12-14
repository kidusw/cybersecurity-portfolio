package report

import (
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/scan"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

func TestPrintableAndHumanBytes(t *testing.T) {
	for in, want := range map[string]string{
		"a\x1b[31mb\nc":          "a?[31mb?c",
		"invoice\u202Etxt.exe":   "invoice?txt.exe", // right-to-left override
		"a\u2066b\u2069c\u200Fd": "a?b?c?d",
		"café/日本":                "café/日本",
	} {
		if got := Printable(in); got != want {
			t.Errorf("Printable(%q) = %q, want %q", in, got, want)
		}
	}
	for n, want := range map[int64]string{1: "1 byte", 900: "900 bytes", 2048: "2.0 KiB", 3 << 20: "3.0 MiB", 5 << 30: "5.0 GiB"} {
		if got := humanBytes(n); got != want {
			t.Errorf("humanBytes(%d) = %q", n, got)
		}
	}
}

func TestHelpers(t *testing.T) {
	for in, want := range map[string]string{
		"src/app.py": "src/app.py", "a b/c#d%.txt": "a%20b/c%23d%25.txt", "a:b.txt": "./a:b.txt",
		"日本/x": "%E6%97%A5%E6%9C%AC/x",
	} {
		if got := uriOf(in); got != want {
			t.Errorf("uriOf(%q) = %q, want %q", in, got, want)
		}
	}
	if pascal("aws-access-key-id") != "AwsAccessKeyId" || pascal("jwt") != "Jwt" {
		t.Error("pascal")
	}
	for in, want := range map[string]string{"dev": "", "v1.2.3": "1.2.3", "0.3.0-rc.1": "0.3.0-rc.1", "1.2": ""} {
		if got := semver(in); got != want {
			t.Errorf("semver(%q) = %q", in, got)
		}
	}
	if got := skipOrder(map[string]int{"zeta": 1, "binary": 2, "ignored": 1, "alpha": 3, "none": 0}); len(got) != 4 ||
		got[0] != "ignored" || got[1] != "binary" || got[2] != "alpha" || got[3] != "zeta" {
		t.Errorf("skipOrder = %v", got)
	}
}

func TestTextAndSummary(t *testing.T) {
	for _, history := range []bool{false, true} {
		rep, _, _ := corpusScan(t, history)
		rep.Summary.Warnings = []string{"odd\x1b[0m"}
		rep.Summary.Skipped["binary"] = 2
		var text, sum strings.Builder
		if err := Text(&text, rep, true); err != nil {
			t.Fatal(err)
		}
		Summary(&sum, rep)
		lines := strings.Split(strings.TrimSpace(text.String()), "\n")
		if len(lines) != len(rep.Findings)+len(rep.Allowed) || !strings.Contains(text.String(), "  filtered: ") {
			t.Errorf("text:\n%s", text.String())
		}
		want := "17 findings (9 critical, 4 high, 4 medium) in 13 files (5.3 KiB), 0ms, ignore rules: gitignore; 7 filtered as not secrets"
		if history {
			want = "17 findings (9 critical, 4 high, 4 medium) in 1 commit (13 file changes, 5.3 KiB added), 0ms; 7 filtered as not secrets"
			if !strings.Contains(lines[0], "  commit ") || !strings.Contains(lines[0], " 2026-01-02") {
				t.Errorf("history line: %s", lines[0])
			}
		}
		if got := sum.String(); !strings.HasPrefix(got, want+"\nskipped: 2 binary\nwarning: odd?[0m\n") {
			t.Errorf("summary:\n%s\nwant prefix:\n%s", got, want)
		}
	}
	var sum strings.Builder
	Summary(&sum, New(scan.Result{Stats: source.Stats{Files: 1, Bytes: 1, IgnoreMode: "git"}}, Meta{}))
	if sum.String() != "0 findings in 1 file (1 byte), 0ms, ignore rules: git\n" {
		t.Errorf("%q", sum.String())
	}
	rep := New(scan.Result{Findings: []models.Finding{{Commit: &models.Commit{SHA: strings.Repeat("a", 40)}, Commits: 3}}}, Meta{})
	var text strings.Builder
	_ = Text(&text, rep, false)
	if !strings.Contains(text.String(), "commit aaaaaaaaaaaa 0001-01-01 (+2 later)") {
		t.Errorf("%q", text.String())
	}
}
