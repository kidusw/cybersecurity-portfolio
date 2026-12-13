package allow

import (
	"strings"
	"testing"
)

func TestEntryNeedsAReasonAndATarget(t *testing.T) {
	tests := []struct {
		entry Entry
		want  string
	}{
		{Entry{Paths: []string{"a"}}, "allow[1].reason"},
		{Entry{Reason: "r"}, "needs paths, secrets or fingerprints"},
		{Entry{Reason: "r", Rules: []string{"jwt"}}, "list it under disable"},
		{Entry{Reason: "r", Secrets: []string{"(unclosed"}}, "allow[1].secrets[1]"},
		{Entry{Reason: "r", Paths: []string{"[bad"}}, "allow[1].paths"},
		{Entry{Reason: "r", Paths: []string{"# comment"}}, "not a glob"},
		{Entry{Reason: "r", Paths: []string{" "}}, "not a glob"},
	}
	for _, tt := range tests {
		_, err := Compile([]Entry{tt.entry})
		if err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: error %v, want %q", tt.entry, err, tt.want)
		}
	}
}

// docsKey is AWS's documentation example key ID, built from parts so this
// file does not trip secret scanners (GitLeakGuard included).
const docsKey = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"

func TestMatchRequiresEveryConditionSet(t *testing.T) {
	l, err := Compile([]Entry{
		{Reason: "lab", Paths: []string{"lab/**"}, Rules: []string{"generic-secret"}},
		{Reason: "docs key", Secrets: []string{`^AKIA[A-Z0-9]*EXAMPLE$`}},
		{Reason: "rotated", Fingerprints: []string{"github-pat:a.go:0123456789abcdef"}},
		{Reason: "both", Paths: []string{"*.md"}, Secrets: []string{"^demo"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		rule, path, secret, fp, want string
	}{
		{"generic-secret", "lab/site/.env", "pw", "x", "lab"},
		{"jwt", "lab/site/.env", "pw", "x", ""}, // rule not listed
		{"generic-secret", "src/.env", "pw", "x", ""},
		{"generic-secret", "lab", "pw", "x", ""}, // lab/** is inside lab only
		{"aws-access-key-id", "any.txt", docsKey, "x", "docs key"},
		{"aws-access-key-id", "any.txt", docsKey + "2", "x", ""},
		{"github-pat", "a.go", "s", "github-pat:a.go:0123456789abcdef", "rotated"},
		{"github-pat", "b.go", "s", "github-pat:b.go:0123456789abcdef", ""},
		{"jwt", "docs/x.md", "demo-token", "f", "both"},
		{"jwt", "docs/x.md", "real-token", "f", ""}, // path alone is not enough
		{"jwt", "x.txt", "demo-token", "f", ""},
	}
	for _, tt := range tests {
		got, ok := l.Match(tt.rule, tt.path, tt.secret, tt.fp)
		if got != tt.want || ok != (tt.want != "") {
			t.Errorf("Match(%s, %s, %s) = %q %v, want %q", tt.rule, tt.path, tt.secret, got, ok, tt.want)
		}
	}
	if l.Len() != 4 {
		t.Error(l.Len())
	}
}

func TestNilListAllowsNothing(t *testing.T) {
	var l *List
	if _, ok := l.Match("r", "p", "s", "f"); ok || l.Len() != 0 {
		t.Error("nil list allowed something")
	}
}
