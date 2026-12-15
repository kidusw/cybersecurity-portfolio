package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

func TestFormatsAndOutputFile(t *testing.T) {
	dir, c := corpusDir(t)
	code, out, errOut := runCLI(t, "scan", "--no-git", "--format", "json", dir)
	if code != exitFindings {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	var rep models.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, out)
	}
	if rep.SchemaVersion != 1 || rep.Tool.Version != version || len(rep.Findings) != len(c.Secrets) ||
		rep.Summary.Filtered == 0 || rep.Mode != "files" {
		t.Errorf("report: %+v", rep.Summary)
	}
	if !strings.Contains(errOut, "findings (") {
		t.Errorf("summary should stay on stderr: %q", errOut)
	}

	sarifPath := filepath.Join(t.TempDir(), "out.sarif")
	code, out, errOut = runCLI(t, "scan", "--no-git", "-f", "sarif", "-o", sarifPath, "-q", dir)
	if code != exitFindings || out != "" || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	var log struct {
		Version string `json:"version"`
		Runs    []struct {
			Results []json.RawMessage `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(data, &log); err != nil || log.Version != "2.1.0" || len(log.Runs[0].Results) != len(c.Secrets) {
		t.Errorf("SARIF: %v %+v", err, log)
	}

	// Text to a file; an existing file is replaced, not appended to.
	textPath := filepath.Join(t.TempDir(), "out.txt")
	if err := os.WriteFile(textPath, []byte(strings.Repeat("old\n", 1000)), 0o600); err != nil {
		t.Fatal(err)
	}
	runCLI(t, "scan", "--no-git", "-o", textPath, dir)
	if data, _ := os.ReadFile(textPath); strings.Contains(string(data), "old") || !strings.Contains(string(data), "aws-access-key-id") {
		t.Errorf("text file:\n%s", data)
	}

	// Nothing found: exit 0 in every format, with an empty list.
	clean := t.TempDir()
	if err := os.WriteFile(filepath.Join(clean, "a.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, format := range []string{"json", "sarif"} {
		code, out, _ := runCLI(t, "scan", "--no-git", "-f", format, clean)
		if code != 0 || !strings.Contains(out, `[]`) {
			t.Errorf("%s on a clean tree: exit %d\n%s", format, code, out)
		}
	}
}

func TestFormatErrors(t *testing.T) {
	dir := t.TempDir()
	code, _, errOut := runCLI(t, "scan", "--format", "xml", dir)
	if code != exitUsage || !strings.Contains(errOut, `--format "xml": want text, json, sarif`) {
		t.Errorf("exit %d: %s", code, errOut)
	}
	code, _, errOut = runCLI(t, "scan", "--no-git", "-o", filepath.Join(dir, "missing", "out.json"), dir)
	if code != exitScanError || !strings.Contains(errOut, "--output:") {
		t.Errorf("exit %d: %s", code, errOut)
	}
}

// TestSARIFPathsAreRepositoryRelative checks --sarif and the URI prefix:
// scanning a folder of a repository gives SARIF locations from the
// repository root (as GitHub reads them), and text paths from the folder.
func TestSARIFPathsAreRepositoryRelative(t *testing.T) {
	dir, git := gitRepo(t)
	sub := filepath.Join(dir, "svc", "api")
	if err := os.MkdirAll(sub, 0o750); err != nil {
		t.Fatal(err)
	}
	token := "gh" + "p_" + strings.Repeat("Zq8", 12)
	if err := os.WriteFile(filepath.Join(sub, "a b.env"), []byte("TOKEN="+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", "-A")
	sarifPath := filepath.Join(t.TempDir(), "r.sarif")
	code, out, errOut := runCLI(t, "scan", "--sarif", sarifPath, sub)
	if code != exitFindings || !strings.HasPrefix(out, "a b.env:1:7") {
		t.Fatalf("exit %d\n%s%s", code, out, errOut)
	}
	data, err := os.ReadFile(sarifPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"uri": "svc/api/a%20b.env"`) {
		t.Errorf("SARIF URI not repository-relative:\n%s", data)
	}
	// Outside a repository (--no-git), paths stay relative to the root.
	code, out, _ = runCLI(t, "scan", "--no-git", "-f", "sarif", sub)
	if code != exitFindings || !strings.Contains(out, `"uri": "a%20b.env"`) {
		t.Errorf("--no-git: %s", out)
	}
	code, _, errOut = runCLI(t, "scan", "--sarif", filepath.Join(dir, "missing", "x.sarif"), sub)
	if code != exitScanError || !strings.Contains(errOut, "--sarif: ") || strings.Contains(errOut, "--output") {
		t.Errorf("exit %d: %s", code, errOut)
	}
}
