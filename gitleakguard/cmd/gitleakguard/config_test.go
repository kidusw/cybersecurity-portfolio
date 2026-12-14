package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
)

func writeConfig(t *testing.T, dir, text string) string {
	t.Helper()
	p := filepath.Join(dir, ".gitleakguard.yml")
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// findingLines returns the stdout lines that start with path.
func findingLines(out, path string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, path+":") {
			got = append(got, l)
		}
	}
	return got
}

func TestCustomRuleFiresAndDisabledRuleDoesNot(t *testing.T) {
	dir, _ := corpusDir(t)
	token := "acme" + "_" + strings.Repeat("k3y9", 8)
	if err := os.WriteFile(filepath.Join(dir, "acme.cfg"), []byte("endpoint=https://acme.example.test\nauth "+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, dir, `
rules:
  - id: acme-api-key
    description: ACME API key
    severity: high
    pattern: '\bacme_(?P<secret>[a-z0-9]{32})\b'
    keywords: [acme_]
disable: [jwt]
override:
  slack-webhook: {severity: low}
`)
	code, out, errOut := runCLI(t, "scan", "--no-git", dir)
	if code != exitFindings {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	if got := findingLines(out, "acme.cfg"); len(got) != 1 || !strings.Contains(got[0], "acme.cfg:2:11  high      acme-api-key") {
		t.Errorf("custom rule: %v", got)
	}
	if strings.Contains(out, " jwt ") || strings.Contains(out, token) {
		t.Errorf("disabled rule fired or secret printed:\n%s", out)
	}
	if !strings.Contains(out, "low       slack-webhook") {
		t.Errorf("override not applied:\n%s", out)
	}
	if !strings.Contains(errOut, "config: "+filepath.Join(dir, ".gitleakguard.yml")) {
		t.Errorf("config path not reported: %s", errOut)
	}
}

// TestEachAllowlistKindSuppressesExactlyWhatItNames compares a scan with an
// allowlist entry against the plain scan: exactly the named findings move
// from findings to allowed.
func TestEachAllowlistKindSuppressesExactlyWhatItNames(t *testing.T) {
	dir, c := corpusDir(t)
	_, base, _ := runCLI(t, "scan", "--no-git", "--no-config", dir)
	baseLines := strings.Split(strings.TrimSpace(base), "\n")

	// A fingerprint and a secret taken from the corpus for the exact entries.
	rs, err := rules.Compile(rules.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	fs := detect.New(rs).Scan("src/app.py", c.Files["src/app.py"])
	var jwtFP string
	for _, f := range fs {
		if f.RuleID == "jwt" {
			jwtFP = f.Fingerprint
		}
	}
	var stripe string
	for _, s := range c.Secrets {
		if s.RuleID == "stripe-secret-key" {
			stripe = s.Value
		}
	}

	tests := []struct {
		name, entry string
		allowed     func(line string) bool
	}{
		{"path glob", `{reason: deploy keys are test keys, paths: ["deploy/"]}`,
			func(l string) bool { return strings.HasPrefix(l, "deploy/") }},
		{"path glob and rule", `{reason: CI, paths: ["*.yml"], rules: [slack-token]}`,
			func(l string) bool {
				return strings.HasPrefix(l, "ci/pipeline.yml:") && strings.Contains(l, "slack-token")
			}},
		{"secret regex", `{reason: known test key, secrets: ['^` + stripe + `$']}`,
			func(l string) bool { return strings.Contains(l, "stripe-secret-key") }},
		{"fingerprint", `{reason: rotated, fingerprints: ["` + jwtFP + `"]}`,
			func(l string) bool { return strings.Contains(l, " jwt ") }},
	}
	// The config is kept outside the scanned tree: an entry naming a secret
	// would otherwise be a finding itself (docs/config.md says to prefer
	// fingerprints for that reason).
	cfgPath := filepath.Join(t.TempDir(), "allow.yml")
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(cfgPath, []byte("allow:\n  - "+tt.entry+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, out, errOut := runCLI(t, "scan", "--no-git", "--report-allowed", "--config", cfgPath, dir)
			var findings, allowed []string
			for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
				if strings.Contains(l, "  filtered: ") {
					continue // filtered by the false-positive filters in both runs
				}
				if i := strings.Index(l, "  allowed: "); i >= 0 {
					allowed = append(allowed, l[:i])
				} else {
					findings = append(findings, l)
				}
			}
			want := 0
			for _, l := range baseLines {
				if tt.allowed(l) {
					want++
					if !contains(allowed, l) {
						t.Errorf("not allowed: %s", l)
					}
				} else if !contains(findings, l) {
					t.Errorf("wrongly allowed or lost: %s", l)
				}
			}
			if want == 0 || len(allowed) != want || len(findings)+len(allowed) != len(baseLines) {
				t.Errorf("%d allowed, want %d; %d findings", len(allowed), want, len(findings))
			}
			if !strings.Contains(errOut, fmt.Sprintf("; %d allowed", want)) {
				t.Errorf("summary: %s", errOut)
			}
			if strings.Contains(out, stripe) {
				t.Error("secret printed")
			}
		})
	}
}

func contains(lines []string, l string) bool {
	for _, x := range lines {
		if x == l {
			return true
		}
	}
	return false
}

func TestAllowedFindingsDoNotFailTheScan(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("DB_PASSWORD="+"Lw9qX7vMz2kRt"+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, dir, "allow:\n  - {reason: lab, paths: [.env]}\n")
	code, out, errOut := runCLI(t, "scan", "--no-git", dir)
	if code != exitOK || out != "" || !strings.HasPrefix(errOut, "config: ") || !strings.Contains(errOut, "; 1 allowed") {
		t.Errorf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	code, out, _ = runCLI(t, "scan", "--no-git", "--report-allowed", dir)
	if code != exitOK || !strings.Contains(out, "allowed: lab") {
		t.Errorf("report-allowed: exit %d, %q", code, out)
	}
	code, out, _ = runCLI(t, "scan", "--no-git", "--no-config", dir)
	if code != exitFindings || !strings.Contains(out, "generic-secret") {
		t.Errorf("--no-config: exit %d, %q", code, out)
	}
}

func TestConfigFlagAndErrors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("nothing\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(t.TempDir(), "custom.yml")
	if err := os.WriteFile(other, []byte("disable: [jwt]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, dir, "disable: [nope]\n") // broken, but --config takes precedence
	if code, _, errOut := runCLI(t, "scan", "--no-git", "--config", other, dir); code != exitOK {
		t.Errorf("--config: exit %d %s", code, errOut)
	}
	code, _, errOut := runCLI(t, "scan", "--no-git", dir)
	if code != exitUsage || !strings.Contains(errOut, `disable[1]: "nope" is not a built-in rule`) {
		t.Errorf("bad discovered config: exit %d %s", code, errOut)
	}
	// A single file is scanned with the config next to it.
	if code, _, _ := runCLI(t, "scan", "--no-git", filepath.Join(dir, "a.txt")); code != exitUsage {
		t.Errorf("config next to a scanned file not used: exit %d", code)
	}
	for _, args := range [][]string{
		{"scan", "--config", other, "--no-config", dir},
		{"scan", "--config", filepath.Join(dir, "missing.yml"), dir},
	} {
		if code, _, errOut := runCLI(t, args...); code != exitUsage {
			t.Errorf("%v: exit %d %s", args, code, errOut)
		}
	}
}

func TestFiltersInlineAllowAndNoFilters(t *testing.T) {
	dir := t.TempDir()
	token := "gh" + "p_" + "Q7rK2mZ9xWv4TnB8sYc3HdP6gJf5Lq1Na0Te"
	files := map[string]string{
		"app.env":    "DB_PASSWORD=changeme123\napi_token: \"%(api_token)s\"\n",
		"fixture.go": `const tok = "` + token + `" // gitleakguard:allow revoked fixture` + "\n",
		"real.env":   "SESSION_SECRET=Tz8q!Lr4vMx2Wk9p\n",
	}
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, out, errOut := runCLI(t, "scan", "--no-config", dir)
	if code != exitFindings || len(strings.Split(strings.TrimSpace(out), "\n")) != 1 || !strings.HasPrefix(out, "real.env:1:") {
		t.Fatalf("exit %d, want only real.env:\n%s%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "; 1 allowed; 2 filtered as not secrets") {
		t.Errorf("summary: %s", errOut)
	}
	_, out, _ = runCLI(t, "scan", "--no-config", "--report-allowed", dir)
	for _, want := range []string{
		`app.env:1:13  medium    generic-secret            ch****  filtered: placeholder: contains "changeme"`,
		"app.env:2:13  medium    generic-secret            %(a****  filtered: placeholder: a template %(...)s",
		"fixture.go:1:14  critical  github-pat                ghp_****  allowed: inline gitleakguard:allow comment",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("--report-allowed lacks %q:\n%s", want, out)
		}
	}
	_, out, errOut = runCLI(t, "scan", "--no-config", "--no-filters", dir)
	if n := len(strings.Split(strings.TrimSpace(out), "\n")); n != 3 || strings.Contains(out, "fixture.go") {
		t.Errorf("--no-filters: want the 2 filtered plus real.env, inline allow still applies:\n%s%s", out, errOut)
	}
}
