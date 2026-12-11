package corpus

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestGenerateIsDeterministic(t *testing.T) {
	a, b := Generate(1), Generate(1)
	for _, p := range a.Paths() {
		if a.Files[p] != b.Files[p] {
			t.Fatalf("%s differs between runs with the same seed", p)
		}
	}
	if Generate(2).Files[".env"] == a.Files[".env"] {
		t.Error("different seeds gave the same .env")
	}
}

// shapes are deliberately loose, independent checks that each generated
// value has the format its rule is about; the real rules arrive in milestone 2.
var shapes = map[string]*regexp.Regexp{
	AWSAccessKeyID:     regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`),
	AWSSecretAccessKey: regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`),
	GitHubPAT:          regexp.MustCompile(`^ghp_[A-Za-z0-9]{36}$`),
	GitHubFineGrained:  regexp.MustCompile(`^github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}$`),
	GitLabPAT:          regexp.MustCompile(`^glpat-[A-Za-z0-9_-]{20}$`),
	SlackToken:         regexp.MustCompile(`^xoxb-\d{12}-\d{13}-[A-Za-z0-9]{24}$`),
	SlackWebhook:       regexp.MustCompile(`^https://hooks\.slack\.com/services/T[A-Z0-9]{8}/B[A-Z0-9]{10}/[A-Za-z0-9]{24}$`),
	StripeSecretKey:    regexp.MustCompile(`^sk_live_[A-Za-z0-9]{24}$`),
	GoogleAPIKey:       regexp.MustCompile(`^AIza[A-Za-z0-9_-]{35}$`),
	PrivateKey:         regexp.MustCompile(`(?s)^-----BEGIN (RSA|OPENSSH) PRIVATE KEY-----\n.*\n-----END (RSA|OPENSSH) PRIVATE KEY-----$`),
	JWT:                regexp.MustCompile(`^eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$`),
	ConnectionString:   regexp.MustCompile(`^[a-z]{8,9}[A-Z]{4}[0-9]+!$`), // the password part
	GenericSecret:      regexp.MustCompile(`^[a-z]{10}[A-Z]{5}[0-9]{4}!$`),
}

func TestEverySecretHasItsShape(t *testing.T) {
	c := Default()
	if len(c.Secrets) < 15 {
		t.Fatalf("only %d secrets", len(c.Secrets))
	}
	for _, s := range c.Secrets {
		re, ok := shapes[s.RuleID]
		if !ok {
			t.Errorf("no shape check for %s", s.RuleID)
			continue
		}
		if !re.MatchString(s.Value) {
			t.Errorf("%s in %s: %q does not have the expected shape", s.RuleID, s.Path, s.Value)
		}
	}
	if got := len(c.RuleIDs()); got != len(shapes) {
		t.Errorf("%d rule IDs covered, want %d", got, len(shapes))
	}
}

func TestSecretsAreOnTheLinesRecorded(t *testing.T) {
	c := Default()
	for _, s := range c.Secrets {
		lines := strings.Split(c.Files[s.Path], "\n")
		first, _, _ := strings.Cut(s.Value, "\n")
		if s.Line < 1 || s.Line > len(lines) || !strings.Contains(lines[s.Line-1], first) {
			t.Errorf("%s: %s not on line %d", s.RuleID, s.Path, s.Line)
		}
	}
	for _, l := range c.LookAlikes {
		if l.Line < 1 || l.Line > strings.Count(c.Files[l.Path], "\n") {
			t.Errorf("look-alike %q: bad line %d in %s", l.Why, l.Line, l.Path)
		}
	}
}

func TestSecretsAreDistinct(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range Default().Secrets {
		if seen[s.Value] {
			t.Errorf("duplicate value for %s", s.RuleID)
		}
		seen[s.Value] = true
	}
}

func TestEveryFileHasALookAlikeOrIsAKey(t *testing.T) {
	c := Default()
	if len(c.LookAlikes) < 20 {
		t.Errorf("only %d look-alikes", len(c.LookAlikes))
	}
	for _, p := range c.Paths() {
		has := false
		for _, l := range c.LookAlikes {
			has = has || l.Path == p
		}
		if !has && !strings.HasPrefix(p, "deploy/id_") {
			t.Errorf("%s has no look-alike", p)
		}
	}
}

func TestGitHubTokensFailTheirChecksum(t *testing.T) {
	for _, s := range Default().Secrets {
		if s.RuleID != GitHubPAT {
			continue
		}
		body, sum := s.Value[:len(s.Value)-6], s.Value[len(s.Value)-6:]
		if sum == GitHubChecksum(body) || sum == GitHubChecksum(strings.TrimPrefix(body, "ghp_")) {
			t.Errorf("generated token has a valid checksum")
		}
	}
	if len(GitHubChecksum("anything")) != 6 {
		t.Error("checksum is not 6 characters")
	}
}

func TestWrite(t *testing.T) {
	dir := t.TempDir()
	c := Default()
	if err := c.Write(dir); err != nil {
		t.Fatal(err)
	}
	for _, p := range c.Paths() {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(p)))
		if err != nil || string(data) != c.Files[p] {
			t.Errorf("%s not written correctly: %v", p, err)
		}
	}
	if err := c.Write(filepath.Join(dir, ".env", "x")); err == nil {
		t.Error("writing under a file should fail")
	}
}
