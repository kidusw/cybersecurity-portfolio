package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

func ids(rs []*rules.Rule) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = r.ID
	}
	return out
}

const full = `
version: 1
rules:
  - id: acme-api-key
    description: ACME API key
    severity: high
    pattern: 'acme_(?P<secret>[a-z0-9]{32})'
    keywords: [ACME_]
disable: [jwt]
override:
  generic-secret:
    severity: low
    description: Possible password
allow:
  - reason: lab site with a deliberately weak password
    paths: ["lab/**"]
    rules: [generic-secret]
`

func TestParseFullConfig(t *testing.T) {
	cfg, err := Parse([]byte(full))
	if err != nil {
		t.Fatal(err)
	}
	got := ids(cfg.Rules)
	if slices.Contains(got, "jwt") {
		t.Error("jwt not disabled")
	}
	if i, g := slices.Index(got, "acme-api-key"), slices.Index(got, "generic-secret"); i < 0 || i > g {
		t.Errorf("custom rule must come before the generic rule: %v", got)
	}
	for _, r := range cfg.Rules {
		if r.ID == "generic-secret" && (r.Severity != models.Low || r.Description != "Possible password") {
			t.Errorf("override not applied: %+v", r)
		}
		if r.ID == "acme-api-key" && r.Keywords[0] != "acme_" {
			t.Errorf("keywords not lowercased: %v", r.Keywords)
		}
	}
	if cfg.Allow.Len() != 1 {
		t.Error("allowlist not loaded")
	}
	// The built-in rules are not changed for the next caller.
	for _, r := range rules.Builtin() {
		if r.ID == "generic-secret" && r.Severity == models.Low {
			t.Error("override leaked into the built-in rules")
		}
	}
}

func TestEmptyConfigIsTheDefault(t *testing.T) {
	for _, text := range []string{"", "# nothing\n", "version: 1\n"} {
		cfg, err := Parse([]byte(text))
		if err != nil || len(cfg.Rules) != len(rules.Builtin()) {
			t.Errorf("%q: %v", text, err)
		}
	}
	def, err := Default()
	if err != nil || len(def.Rules) != len(rules.Builtin()) || def.Allow.Len() != 0 || def.Path != "" {
		t.Errorf("default %+v %v", def, err)
	}
}

// TestStrictValidation checks that every mistake is an error naming where
// it is.
func TestStrictValidation(t *testing.T) {
	tests := []struct{ name, text, want string }{
		{"unknown top-level key", "rulez: []\n", "field rulez not found"},
		{"unknown rule key", "rules:\n  - id: x\n    regex: a\n", "field regex not found"},
		{"typo in allow", "allow:\n  - reason: r\n    path: [a]\n", "field path not found"},
		{"duplicate key", "disable: [jwt]\ndisable: [jwt]\n", "already defined"},
		{"wrong type", "disable: jwt\n", "cannot unmarshal"},
		{"version", "version: 2\n", "version: 2 is not supported"},
		{"entropy range", "rules:\n  - {id: x, description: x, severity: low, pattern: '(?P<secret>a+)', keywords: [a], entropy: 9}\n",
			"rules[1] (x): entropy 9 must be between 0 and 8 bits per character"},
		{"disable unknown", "disable: [jwt, nope]\n", `disable[2]: "nope" is not a built-in rule`},
		{"override unknown", "override:\n  nope: {severity: low}\n", "override.nope: not a built-in rule"},
		{"override disabled", "disable: [jwt]\noverride:\n  jwt: {severity: low}\n", "override.jwt: the rule is also disabled"},
		{"override severity", "override:\n  jwt: {severity: urgent}\n", "override.jwt.severity"},
		{"custom shadows built-in", "rules:\n  - {id: jwt, description: d, severity: low, pattern: '(?P<secret>a)', keywords: [a]}\n", "rules[1] (jwt): id is a built-in rule"},
		{"custom bad severity", "rules:\n  - {id: x, description: d, severity: meh, pattern: '(?P<secret>a)', keywords: [a]}\n", "rules[1] (x).severity"},
		{"custom bad regex", "rules:\n  - {id: x, description: d, severity: low, pattern: '(?P<secret>a', keywords: [a]}\n", "rules[1] (x): pattern"},
		{"custom no group", "rules:\n  - {id: x, description: d, severity: low, pattern: 'a+', keywords: [a]}\n", "no (?P<secret>"},
		{"custom no keywords", "rules:\n  - {id: x, description: d, severity: low, pattern: '(?P<secret>a)'}\n", "no keywords"},
		{"custom duplicate", "rules:\n  - {id: x, description: d, severity: low, pattern: '(?P<secret>a)', keywords: [a]}\n  - {id: x, description: d, severity: low, pattern: '(?P<secret>b)', keywords: [b]}\n", `rule "x" is defined twice`},
		{"allow unknown rule", "allow:\n  - {reason: r, paths: [a], rules: [nope]}\n", `allow[1].rules[1]: "nope" is not an enabled rule`},
		{"allow disabled rule", "disable: [jwt]\nallow:\n  - {reason: r, paths: [a], rules: [jwt]}\n", `"jwt" is not an enabled rule`},
		{"allow without reason", "allow:\n  - {paths: [a]}\n", "allow[1].reason"},
		{"allow bad secret regex", "allow:\n  - {reason: r, secrets: ['(x']}\n", "allow[1].secrets[1]"},
	}
	for _, tt := range tests {
		_, err := Parse([]byte(tt.text))
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v, want it to contain %q", tt.name, err, tt.want)
		}
	}
}

func TestErrorsAreAllReportedAtOnce(t *testing.T) {
	_, err := Parse([]byte("version: 3\ndisable: [nope]\nallow:\n  - {paths: [a]}\n"))
	if err == nil || strings.Count(err.Error(), "\n") < 2 {
		t.Errorf("want three errors, got %v", err)
	}
}

func TestCustomRulesComeBeforeEveryGenericRule(t *testing.T) {
	custom := "rules:\n  - {id: x, description: d, severity: low, pattern: '(?P<secret>a)', keywords: [a]}\n"
	cfg, err := Parse([]byte(custom))
	if err != nil {
		t.Fatal(err)
	}
	x := slices.Index(ids(cfg.Rules), "x")
	for i, r := range cfg.Rules {
		if r.Generic && i < x {
			t.Errorf("generic rule %s before the custom rule", r.ID)
		}
	}
	cfg, err = Parse([]byte("disable: [generic-secret, connection-string]\n" + custom))
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(cfg.Rules); got[len(got)-1] != "x" {
		t.Errorf("with no generic rules the custom rule goes last: %v", got)
	}
}

func TestFindAndLoad(t *testing.T) {
	dir := t.TempDir()
	if p, err := Find(dir); p != "" || err != nil {
		t.Fatalf("empty dir: %q %v", p, err)
	}
	yaml := filepath.Join(dir, ".gitleakguard.yaml")
	if err := os.WriteFile(yaml, []byte("disable: [jwt]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Find(dir)
	if err != nil || p != yaml {
		t.Fatalf("Find = %q %v", p, err)
	}
	yml := filepath.Join(dir, ".gitleakguard.yml")
	if err := os.WriteFile(yml, []byte("disable: [nope]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, _ := Find(dir); p != yml {
		t.Errorf(".yml should win, got %q", p)
	}
	if _, err := Load(yml); err == nil || !strings.HasPrefix(err.Error(), yml+": ") {
		t.Errorf("error does not name the file: %v", err)
	}
	cfg, err := Load(yaml)
	if err != nil || cfg.Path != yaml {
		t.Errorf("Load = %+v %v", cfg, err)
	}
	if _, err := Load(filepath.Join(dir, "missing.yml")); err == nil {
		t.Error("missing file loaded")
	}
	big := filepath.Join(dir, "big.yml")
	if err := os.WriteFile(big, []byte("#"+strings.Repeat("x", MaxSize)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(big); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Errorf("big file: %v", err)
	}
	sub := t.TempDir()
	if err := os.Mkdir(filepath.Join(sub, ".gitleakguard.yml"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, err := Find(sub); err == nil {
		t.Error("a directory named .gitleakguard.yml was accepted")
	}
}
