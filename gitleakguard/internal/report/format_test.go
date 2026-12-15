package report

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/jsonschema-go/jsonschema"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/corpus"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/scan"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata/")

const testVersion = "1.0.0-test"

// corpusScan scans the generated corpus, as files or as one commit, with a
// zero duration so reports are the same on every run.
func corpusScan(t *testing.T, history bool) (models.Report, []*rules.Rule, corpus.Corpus) {
	t.Helper()
	c := corpus.Default()
	dir := t.TempDir()
	if err := c.Write(dir); err != nil {
		t.Fatal(err)
	}
	rs, err := rules.Compile(rules.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	det := detect.New(rs)
	var res scan.Result
	if history {
		gitInit(t, dir)
		res, err = scan.History(context.Background(), dir, det, scan.HistoryOptions{})
	} else {
		res, err = scan.Dir(context.Background(), dir, det, scan.Options{Source: source.Options{NoGit: true}})
	}
	if err != nil {
		t.Fatal(err)
	}
	res.Duration = 0
	res.Root = "corpus"
	return New(res, Meta{Version: testVersion}), rs, c
}

func gitInit(t *testing.T, dir string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, args := range [][]string{{"init", "-q", "-b", "main"}, {"add", "-A"}, {"commit", "-q", "-m", "corpus"}} {
		cmd := exec.Command("git", append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.test",
			"-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_DATE=2026-01-02T12:00:00Z", "GIT_COMMITTER_DATE=2026-01-02T12:00:00Z")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

// render writes a report in every format, with and without allowed matches.
func render(t *testing.T, rep models.Report, rs []*rules.Rule) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for _, allowed := range []bool{false, true} {
		var text, js, sarif bytes.Buffer
		if err := Text(&text, rep, allowed); err != nil {
			t.Fatal(err)
		}
		if err := JSON(&js, rep); err != nil {
			t.Fatal(err)
		}
		if err := SARIF(&sarif, rep, rs, SARIFOptions{WithAllowed: allowed}); err != nil {
			t.Fatal(err)
		}
		out[fmt.Sprintf("text allowed=%v", allowed)] = text.Bytes()
		out[fmt.Sprintf("json allowed=%v", allowed)] = js.Bytes()
		out[fmt.Sprintf("sarif allowed=%v", allowed)] = sarif.Bytes()
	}
	return out
}

// TestNoSecretInAnyFormat is the masking rule for reports: no output holds
// a corpus secret, or even its last 8 characters (random in every format;
// the first ones can be public, like a webhook's https://).
func TestNoSecretInAnyFormat(t *testing.T) {
	for _, history := range []bool{false, true} {
		rep, rs, c := corpusScan(t, history)
		if len(rep.Findings) != len(c.Secrets) {
			t.Fatalf("history=%v: %d findings, want %d", history, len(rep.Findings), len(c.Secrets))
		}
		for name, out := range render(t, rep, rs) {
			for _, s := range c.Secrets {
				for _, part := range []string{s.Value, s.Value[len(s.Value)-8:]} {
					if bytes.Contains(out, []byte(part)) || bytes.Contains(out, jsonEscaped(part)) {
						t.Errorf("history=%v %s: holds %s's secret (%d chars shown)", history, name, s.RuleID, len(part))
					}
				}
			}
		}
	}
}

func jsonEscaped(s string) []byte {
	b, _ := json.Marshal(s)
	return bytes.Trim(b, `"`)
}

func loadSchema(t *testing.T, path string) *jsonschema.Resolved {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var s jsonschema.Schema
	if err := json.Unmarshal(data, &s); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	rs, err := s.Resolve(nil)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return rs
}

func validate(t *testing.T, schema *jsonschema.Resolved, name string, data []byte) {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("%s: not JSON: %v", name, err)
	}
	if err := schema.Validate(v); err != nil {
		t.Errorf("%s does not match the schema: %v", name, err)
	}
}

// TestJSONMatchesItsSchema checks both modes against docs/report.schema.json,
// whose objects allow no unknown properties, so the schema and the code
// cannot drift apart.
func TestJSONMatchesItsSchema(t *testing.T) {
	schema := loadSchema(t, filepath.Join("..", "..", "docs", "report.schema.json"))
	for _, history := range []bool{false, true} {
		rep, rs, _ := corpusScan(t, history)
		out := render(t, rep, rs)
		validate(t, schema, fmt.Sprintf("history=%v", history), out["json allowed=false"])
		if history && (rep.Mode != "history" || rep.Findings[0].Commit == nil || rep.Summary.Commits != 1) {
			t.Errorf("history report: %+v", rep.Summary)
		}
	}
	var empty bytes.Buffer
	if err := JSON(&empty, New(scan.Result{}, Meta{Version: "dev"})); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(empty.String(), `"findings": [],`) || !strings.Contains(empty.String(), `"warnings": []`) {
		t.Errorf("empty report has null lists:\n%s", empty.String())
	}
	// A report with a field the schema does not know must fail, or the
	// test above proves nothing.
	var v map[string]any
	_ = json.Unmarshal(empty.Bytes(), &v)
	v["surprise"] = true
	if schema.Validate(v) == nil {
		t.Error("the schema accepted an unknown property")
	}
}

// TestSARIFGolden compares the SARIF for the corpus, allowed matches
// included, with testdata/corpus.sarif. Run with -update after an
// intended change, and review the diff.
func TestSARIFGolden(t *testing.T) {
	rep, rs, _ := corpusScan(t, false)
	got := render(t, rep, rs)["sarif allowed=true"]
	golden := filepath.Join("testdata", "corpus.sarif")
	if *update {
		if err := os.WriteFile(golden, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n")), got) {
		t.Errorf("SARIF differs from %s; run go test ./internal/report -run SARIFGolden -update and review the diff", golden)
	}
}

// TestSARIFResultsPointAtTheirRules checks the links inside a log that a
// schema cannot express.
func TestSARIFResultsPointAtTheirRules(t *testing.T) {
	for _, history := range []bool{false, true} {
		rep, rs, _ := corpusScan(t, history)
		var log sarifLog
		if err := json.Unmarshal(render(t, rep, rs)["sarif allowed=true"], &log); err != nil {
			t.Fatal(err)
		}
		run := log.Runs[0]
		if len(run.Tool.Driver.Rules) != len(rs) || run.Tool.Driver.SemanticVersion != testVersion {
			t.Fatalf("driver %+v", run.Tool.Driver)
		}
		if want := len(rep.Findings) + len(rep.Allowed); len(run.Results) != want {
			t.Fatalf("%d results, want %d", len(run.Results), want)
		}
		for i, r := range run.Results {
			rule := run.Tool.Driver.Rules[r.RuleIndex]
			loc := r.Locations[0].PhysicalLocation
			switch {
			case rule.ID != r.RuleID:
				t.Errorf("result %d: ruleIndex %d is %s, ruleId %s", i, r.RuleIndex, rule.ID, r.RuleID)
			case r.Level != rule.DefaultConfiguration.Level:
				t.Errorf("result %d: level %s, rule default %s", i, r.Level, rule.DefaultConfiguration.Level)
			case r.PartialFingerprints[FingerprintKey] == "":
				t.Errorf("result %d: no fingerprint", i)
			case strings.Contains(loc.ArtifactLocation.URI, `\`) || loc.ArtifactLocation.URIBaseID != "%SRCROOT%":
				t.Errorf("result %d: location %+v", i, loc.ArtifactLocation)
			case loc.Region.StartLine < 1 || loc.Region.EndColumn <= loc.Region.StartColumn && loc.Region.EndLine == loc.Region.StartLine:
				t.Errorf("result %d: region %+v", i, loc.Region)
			case (i >= len(rep.Findings)) != (len(r.Suppressions) == 1):
				t.Errorf("result %d: suppressions %+v", i, r.Suppressions)
			case history && r.Properties["commit"] == nil:
				t.Errorf("result %d: no commit", i)
			}
		}
		for _, rule := range run.Tool.Driver.Rules {
			if rule.Properties["security-severity"] == "" || rule.HelpURI == "" {
				t.Errorf("rule %s: %+v", rule.ID, rule)
			}
		}
	}
}

func TestSARIFRejectsAFindingForAnUnknownRule(t *testing.T) {
	rep := models.Report{Findings: []models.Finding{{RuleID: "nope"}}}
	if err := SARIF(&bytes.Buffer{}, rep, nil, SARIFOptions{}); err == nil || !strings.Contains(err.Error(), `"nope"`) {
		t.Errorf("err = %v", err)
	}
}

func TestSARIFNotificationsAndSuppressionKinds(t *testing.T) {
	rs, err := rules.Compile(rules.Builtin())
	if err != nil {
		t.Fatal(err)
	}
	loc := models.Location{Path: "a b.env", StartLine: 1, EndLine: 1, StartColumn: 1, EndColumn: 9}
	rep := models.Report{
		Allowed: []models.Finding{
			{RuleID: "jwt", Severity: models.Medium, Location: loc, AllowedBy: "inline gitleakguard:allow comment"},
			{RuleID: "jwt", Severity: models.Medium, Location: loc, AllowedBy: "test fixtures"},
			{RuleID: "generic-secret", Severity: models.Low, Location: loc, FilteredBy: "placeholder: x"},
		},
		Summary: models.Summary{Warnings: []string{"git: something odd"}},
	}
	var buf bytes.Buffer
	if err := SARIF(&buf, rep, rs, SARIFOptions{WithAllowed: true, URIPrefix: "svc/"}); err != nil {
		t.Fatal(err)
	}
	var log sarifLog
	if err := json.Unmarshal(buf.Bytes(), &log); err != nil {
		t.Fatal(err)
	}
	run := log.Runs[0]
	kinds := []string{}
	for _, r := range run.Results {
		kinds = append(kinds, r.Suppressions[0].Kind+":"+r.Suppressions[0].Justification)
	}
	want := "inSource:inline gitleakguard:allow comment|external:test fixtures|external:not a secret: placeholder: x"
	if strings.Join(kinds, "|") != want {
		t.Errorf("suppressions %v", kinds)
	}
	if run.Results[2].Level != "note" || run.Results[0].Locations[0].PhysicalLocation.ArtifactLocation.URI != "svc/a%20b.env" {
		t.Errorf("%+v", run.Results)
	}
	if n := run.Invocations[0].ToolExecutionNotifications; len(n) != 1 || n[0].Message.Text != "git: something odd" {
		t.Errorf("notifications %+v", n)
	}
	if run.Tool.Driver.SemanticVersion != "" {
		t.Error("semantic version for an empty version")
	}
}
