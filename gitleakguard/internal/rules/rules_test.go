package rules

import (
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

func TestBuiltinRulesCompile(t *testing.T) {
	rs, err := Compile(Builtin())
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) < 13 {
		t.Errorf("%d rules", len(rs))
	}
	if !rs[len(rs)-1].Generic {
		t.Error("the generic rule should be last")
	}
}

func TestBuiltinReturnsACopy(t *testing.T) {
	a := Builtin()
	a[0].Keywords[0] = "changed"
	if Builtin()[0].Keywords[0] == "changed" {
		t.Error("Builtin shares state between calls")
	}
}

func TestCompileRejectsBadRules(t *testing.T) {
	good := Rule{ID: "x", Description: "d", Severity: models.Low, Pattern: `(?P<secret>a+)`, Keywords: []string{"a"}}
	tests := []struct {
		name   string
		change func(*Rule)
		want   string
	}{
		{"bad id", func(r *Rule) { r.ID = "Has Space" }, "lowercase"},
		{"dash at end", func(r *Rule) { r.ID = "x-" }, "lowercase"},
		{"no description", func(r *Rule) { r.Description = "" }, "description"},
		{"bad severity", func(r *Rule) { r.Severity = "urgent" }, "severity"},
		{"no keywords", func(r *Rule) { r.Keywords = nil }, "keywords"},
		{"empty keyword", func(r *Rule) { r.Keywords = []string{" "} }, "keyword 1"},
		{"bad regex", func(r *Rule) { r.Pattern = `(?P<secret>a` }, "pattern"},
		{"no secret group", func(r *Rule) { r.Pattern = `(a+)` }, "no (?P<secret>"},
	}
	for _, tt := range tests {
		r := good
		r.Keywords = []string{"a"}
		tt.change(&r)
		err := r.Compile()
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%s: error %v, want it to mention %q", tt.name, err, tt.want)
		}
	}
	r := good
	if err := r.Compile(); err != nil {
		t.Fatal(err)
	}
	if _, err := Compile([]Rule{good, good}); err == nil || !strings.Contains(err.Error(), "twice") {
		t.Errorf("duplicate: %v", err)
	}
}

func TestKeywordsAreLowercased(t *testing.T) {
	r := Rule{ID: "x", Description: "d", Severity: models.Low, Pattern: `(?P<secret>A)`, Keywords: []string{"AKIA"}}
	if err := r.Compile(); err != nil || r.Keywords[0] != "akia" {
		t.Errorf("%v %v", r.Keywords, err)
	}
}

func TestSecretSpanUsesTheFirstGroupThatMatched(t *testing.T) {
	r := Rule{ID: "x", Description: "d", Severity: models.Low, Keywords: []string{"k"},
		Pattern: `k=(?:"(?P<secret>[^"]+)"|(?P<secret>\w+))`}
	if err := r.Compile(); err != nil {
		t.Fatal(err)
	}
	for text, want := range map[string]string{`k="quoted"`: "quoted", `k=bare`: "bare"} {
		m := r.Regexp().FindStringSubmatchIndex(text)
		s, e, ok := r.SecretSpan(m)
		if !ok || text[s:e] != want {
			t.Errorf("%s: got %q", text, text[s:e])
		}
	}
	if _, _, ok := r.SecretSpan([]int{0, 1, -1, -1, -1, -1}); ok {
		t.Error("span from a match with no secret group")
	}
}
