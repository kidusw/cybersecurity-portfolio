package detect

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/corpus"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

func builtin(t testing.TB) *Detector {
	t.Helper()
	rs, err := rules.Compile(rules.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	return New(rs)
}

func scanCorpus(t *testing.T) (corpus.Corpus, []models.Finding) {
	t.Helper()
	d := builtin(t)
	c := corpus.Default()
	var all []models.Finding
	for _, p := range c.Paths() {
		all = append(all, d.Scan(p, c.Files[p])...)
	}
	return c, all
}

// counted keeps the findings that count: not filtered, not allowed.
func counted(fs []models.Finding) []models.Finding {
	var out []models.Finding
	for _, f := range fs {
		if f.FilteredBy == "" && f.AllowedBy == "" {
			out = append(out, f)
		}
	}
	return out
}

func at(fs []models.Finding, path string, line int) []models.Finding {
	var out []models.Finding
	for _, f := range fs {
		if f.Location.Path == path && f.Location.StartLine == line {
			out = append(out, f)
		}
	}
	return out
}

// TestEveryCorpusSecretIsFoundByItsRule is milestone 2's acceptance test.
func TestEveryCorpusSecretIsFoundByItsRule(t *testing.T) {
	c, all := scanCorpus(t)
	findings := counted(all)
	for _, s := range c.Secrets {
		got := at(findings, s.Path, s.Line)
		if len(got) != 1 || got[0].RuleID != s.RuleID {
			t.Errorf("%s:%d: want one %s finding, got %v", s.Path, s.Line, s.RuleID, got)
		}
	}
}

func TestNoFindingsOutsideTheExpectedSecrets(t *testing.T) {
	c, all := scanCorpus(t)
	expected := map[string]bool{}
	for _, s := range c.Secrets {
		expected[fmt.Sprintf("%s:%d", s.Path, s.Line)] = true
	}
	for _, f := range counted(all) {
		key := fmt.Sprintf("%s:%d", f.Location.Path, f.Location.StartLine)
		if !expected[key] {
			t.Errorf("unexpected %s finding at %s (%s)", f.RuleID, key, f.Masked)
		}
	}
}

// TestNoLookAlikeIsReported is milestone 5's acceptance test: no look-alike
// in the corpus is reported. Those the corpus marks for a filter must reach
// that filter (they match a pattern); the rest must not match at all.
func TestNoLookAlikeIsReported(t *testing.T) {
	c, all := scanCorpus(t)
	for _, l := range c.LookAlikes {
		raw := at(all, l.Path, l.Line)
		if got := counted(raw); len(got) > 0 {
			t.Errorf("%s:%d (%s) reported as %s", l.Path, l.Line, l.Why, got[0].RuleID)
			continue
		}
		switch {
		case l.Filter == "" && len(raw) > 0:
			t.Errorf("%s:%d (%s) matched %s; the pattern should reject it (%s)", l.Path, l.Line, l.Why,
				raw[0].RuleID, raw[0].FilteredBy)
		case l.Filter != "" && (len(raw) == 0 || !strings.HasPrefix(raw[0].FilteredBy, l.Filter+":")):
			t.Errorf("%s:%d (%s) should be dropped by the %s filter, got %+v", l.Path, l.Line, l.Why, l.Filter, raw)
		}
	}
}

// TestCorpusPrecisionAndRecall is the corpus benchmark: precision is the
// share of reported findings that are real secrets, recall the share of real
// secrets reported.
func TestCorpusPrecisionAndRecall(t *testing.T) {
	c, all := scanCorpus(t)
	reported := counted(all)
	tp := 0
	for _, s := range c.Secrets {
		for _, f := range at(reported, s.Path, s.Line) {
			if f.RuleID == s.RuleID {
				tp++
			}
		}
	}
	precision := float64(tp) / float64(len(reported))
	recall := float64(tp) / float64(len(c.Secrets))
	t.Logf("corpus: %d secrets, %d look-alikes; reported %d, true positives %d; precision %.2f, recall %.2f; %d filtered",
		len(c.Secrets), len(c.LookAlikes), len(reported), tp, precision, recall, len(all)-len(reported))
	if precision != 1 || recall != 1 {
		t.Errorf("precision %.2f, recall %.2f, want 1 and 1", precision, recall)
	}
}

func TestFindingsNeverHoldTheSecret(t *testing.T) {
	c, findings := scanCorpus(t)
	out, err := json.Marshal(findings)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range c.Secrets {
		for _, part := range strings.Split(s.Value, "\n") {
			if len(part) >= 8 && strings.Contains(string(out), part) {
				t.Errorf("%s secret from %s appears in findings", s.RuleID, s.Path)
			}
		}
	}
	for _, f := range findings {
		if !strings.HasSuffix(f.Masked, "****") || len(f.Masked) > 8 {
			t.Errorf("%s: masked form %q", f.RuleID, f.Masked)
		}
	}
}

func TestEveryBuiltinRuleHasACorpusSecret(t *testing.T) {
	c := corpus.Default()
	have := map[string]bool{}
	for _, id := range c.RuleIDs() {
		have[id] = true
	}
	for _, r := range rules.Builtin() {
		if !have[r.ID] {
			t.Errorf("rule %s has no secret in the corpus", r.ID)
		}
	}
}

// Examples beyond the corpus, built from parts so this file holds no
// secret-shaped text.
func TestRuleExamples(t *testing.T) {
	// a gives n varied characters: random-looking enough to pass the
	// entropy filter, like a real key.
	a := func(n int) string { return strings.Repeat("q7Rk2LmZ9xWv4TnB8sYc3HdP6gJf5", 1+n/29)[:n] }
	u := func(n int) string { return strings.Repeat("Q7ZK", n)[:n] }
	d := func(n int) string { return strings.Repeat("4821", n)[:n] }
	pem := func(kind, headers string) string {
		return "-----BEGIN " + kind + "PRIVATE KEY-----\n" + headers + a(64) + "\n" + a(20) + "==\n-----END " + kind + "PRIVATE KEY-----\n"
	}
	tests := []struct {
		name, text, rule string // rule "" means no finding
	}{
		{"temporary AWS key", "key=" + "AS" + "IA" + u(16), "aws-access-key-id"},
		{"AWS key inside a word", "X" + "AK" + "IA" + u(16), ""},
		{"AWS key too long", "AK" + "IA" + u(17), ""},
		{"AWS secret in JSON", `{"aws_secret_access_key": "` + a(40) + `"}`, "aws-secret-access-key"},
		{"AWS secret too long", "AWS_SECRET_ACCESS_KEY=" + a(41), "generic-secret"},
		{"GitHub OAuth token", "gh" + "o_" + a(36), "github-pat"},
		{"GitHub token too short", "gh" + "p_" + a(35), ""},
		{"Slack user token", "xo" + "xp-" + d(12) + "-" + d(12) + "-" + d(13) + "-" + a(32), "slack-token"},
		{"Slack token without digits", "xo" + "xb-" + a(40), ""},
		{"Stripe restricted key", "rk" + "_live_" + a(30), "stripe-secret-key"},
		{"Stripe test key", "sk" + "_test_" + a(30), ""},
		{"EC private key", pem("EC ", ""), "private-key"},
		{"encrypted PEM with headers", pem("RSA ", "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,"+d(32)+"\n\n"), "private-key"},
		{"PKCS8 private key", pem("", ""), "private-key"},
		{"private key, CRLF", strings.ReplaceAll(pem("RSA ", ""), "\n", "\r\n"), "private-key"},
		{"public key", strings.ReplaceAll(pem("", ""), "PRIVATE", "PUBLIC"), ""},
		{"BEGIN line alone", "-----BEGIN " + "RSA PRIVATE KEY-----", ""},
		{"JWT without a JSON payload", "eyJ" + a(20) + "." + a(20) + "." + a(30), ""},
		{"MySQL URL", "mysql://root:" + a(12) + "@localhost/db", "connection-string"},
		{"Redis URL with empty user", "rediss://:" + a(16) + "@cache:6380", "connection-string"},
		{"URL with a user only", "postgres://app@db/app", ""},
		{"HTTPS URL is not a database", "https://user:" + a(12) + "@example.test/", ""},
		{"Go := assignment", `dbPassword := "` + a(14) + `"`, "generic-secret"},
		{"JSON key", `{"client_secret": "` + a(24) + `"}`, "generic-secret"},
		{"shell export", "export API_KEY=" + a(24), "generic-secret"},
		{"YAML with a comment", "  password: " + a(16) + "  # rotate monthly", "generic-secret"},
		{"Ruby hash rocket", `:auth_token => '` + a(20) + `'`, "generic-secret"},
		{"value too short", `password = "` + a(7) + `"`, ""},
		{"function call", `password = getPassword(user)`, ""},
		{"value with spaces", `password: this is a sentence about it`, ""},
		{"comparison", `if password == "` + a(12) + `" {`, ""},
		{"name without a secret word", `username = "` + a(16) + `"`, ""},
		{"secret word in the value only", `header = "X-Auth-Token-` + a(10) + `"`, ""},
	}
	det := builtin(t)
	for _, tt := range tests {
		fs := counted(det.Scan("x", tt.text))
		switch {
		case tt.rule == "" && len(fs) > 0:
			t.Errorf("%s: unexpected %s finding", tt.name, fs[0].RuleID)
		case tt.rule != "" && (len(fs) != 1 || fs[0].RuleID != tt.rule):
			ids := []string{}
			for _, f := range fs {
				ids = append(ids, f.RuleID)
			}
			t.Errorf("%s: got %v, want [%s]", tt.name, ids, tt.rule)
		}
	}
}

func TestPositionsCountRunesAndLines(t *testing.T) {
	secret := "ghp_" + strings.Repeat("Zz9", 12)
	text := "# héllo wörld\r\nnamé = \"" + secret + "\"\n"
	fs := builtin(t).Scan("a/b.py", text)
	if len(fs) != 1 {
		t.Fatalf("%d findings", len(fs))
	}
	want := models.Location{Path: "a/b.py", StartLine: 2, EndLine: 2, StartColumn: 9, EndColumn: 9 + len(secret)}
	if fs[0].Location != want {
		t.Errorf("got %+v, want %+v", fs[0].Location, want)
	}
	key := "-----BEGIN " + "RSA PRIVATE KEY-----\n" + strings.Repeat("A", 64) + "\n" + strings.Repeat("B", 10) + "\n-----END " + "RSA PRIVATE KEY-----"
	fs = builtin(t).Scan("k", "\n"+key)
	if len(fs) != 1 || fs[0].Location.StartLine != 3 || fs[0].Location.EndLine != 4 || fs[0].Location.EndColumn != 11 {
		t.Errorf("multi-line key location %+v", fs)
	}
}

func TestGenericGivesWayToAFormatRule(t *testing.T) {
	fs := builtin(t).Scan("x", `GITHUB_TOKEN = "`+"ghp_"+strings.Repeat("k", 36)+`"`)
	if len(fs) != 1 || fs[0].RuleID != "github-pat" {
		t.Errorf("%v", fs)
	}
	// Two generic findings on different spans both stay.
	fs = builtin(t).Scan("x", "password = "+strings.Repeat("q", 12)+"\ntoken = "+strings.Repeat("r", 12))
	if len(fs) != 2 {
		t.Errorf("%d findings", len(fs))
	}
}

func TestSameSpanFromTwoRulesOfOneKindIsReportedOnce(t *testing.T) {
	rs, err := rules.Compile([]rules.Rule{
		{ID: "one", Description: "d", Severity: models.High, Pattern: `(?P<secret>tok_[a-z]{8})`, Keywords: []string{"tok_"}},
		{ID: "two", Description: "d", Severity: models.High, Pattern: `(?P<secret>tok_[a-z]{8})`, Keywords: []string{"tok_"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	fs := New(rs).Scan("x", "tok_abcdefgh")
	if len(fs) != 1 || fs[0].RuleID != "one" {
		t.Errorf("%v", fs)
	}
}

func TestFingerprints(t *testing.T) {
	rs, _ := rules.Compile(rules.Builtin())
	var format, generic *rules.Rule
	for _, r := range rs {
		switch r.ID {
		case "github-pat":
			format = r
		case "generic-secret":
			generic = r
		}
	}
	f1 := Fingerprint(format, "a.go", 3, "value-one")
	if f1 != Fingerprint(format, "a.go", 99, "value-one") {
		t.Error("format fingerprint changed with the line")
	}
	if f1 == Fingerprint(format, "a.go", 3, "value-two") || f1 == Fingerprint(format, "b.go", 3, "value-one") {
		t.Error("format fingerprint ignores the secret or path")
	}
	if !strings.HasPrefix(f1, "github-pat:a.go:") || len(f1) != len("github-pat:a.go:")+16 {
		t.Errorf("format fingerprint %q", f1)
	}
	if g := Fingerprint(generic, "a.env", 7, "hunter2hunter2"); g != "generic-secret:a.env:7" || strings.Contains(g, "hunter") {
		t.Errorf("generic fingerprint %q", g)
	}
}

func TestScanIsSafeForConcurrentUse(t *testing.T) {
	det := builtin(t)
	c := corpus.Default()
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for _, p := range c.Paths() {
				det.Scan(p, c.Files[p])
			}
		}()
	}
	wg.Wait()
}

func BenchmarkScanCorpus(b *testing.B) {
	det := builtin(b)
	c := corpus.Default()
	size := 0
	for _, p := range c.Paths() {
		size += len(c.Files[p])
	}
	b.SetBytes(int64(size))
	for b.Loop() {
		for _, p := range c.Paths() {
			det.Scan(p, c.Files[p])
		}
	}
}

func TestInlineAllowAndFilterMarks(t *testing.T) {
	det := builtin(t)
	token := "gh" + "p_" + strings.Repeat("Zq8", 12)
	fs := det.Scan("x", `token = "`+token+`" // gitleakguard:allow rotated test fixture`)
	if len(fs) != 1 || fs[0].AllowedBy != "inline gitleakguard:allow comment" {
		t.Errorf("inline allow: %+v", fs)
	}
	// On a private key, the marker may be on any line of the match, such as
	// after the closing quote of a key embedded in code.
	key := "key := `-----BEGIN " + "RSA PRIVATE KEY-----\n" + strings.Repeat("Q9z", 30) + "\n-----END " + "RSA PRIVATE KEY-----` // gitleakguard:allow"
	if fs := det.Scan("k", key); len(fs) != 1 || fs[0].AllowedBy == "" {
		t.Errorf("key: %+v", fs)
	}
	// A marker on another line does not count.
	if fs := counted(det.Scan("x", "# gitleakguard:allow\ntoken = \""+token+"\"")); len(fs) != 1 {
		t.Errorf("marker on the line above allowed it: %+v", fs)
	}
	fs = det.Scan("x", "password = changeme123")
	if len(fs) != 1 || fs[0].FilteredBy != `placeholder: contains "changeme"` || len(counted(fs)) != 0 {
		t.Errorf("filtered: %+v", fs)
	}
	if fs := counted(det.WithoutFilters().Scan("x", "password = changeme123")); len(fs) != 1 {
		t.Errorf("WithoutFilters still filtered: %+v", fs)
	}
	if fs := det.WithoutFilters().Scan("x", "password = q7Rk2LmZ9x # gitleakguard:allow"); len(fs) != 1 || fs[0].AllowedBy == "" {
		t.Errorf("inline allow must hold without filters: %+v", fs)
	}
}
