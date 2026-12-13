package ignore

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCompile(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		isDir   bool
		want    bool
	}{
		// bare names match at any depth
		{"*.log", "debug.log", false, true},
		{"*.log", "a/b/debug.log", false, true},
		{"*.log", "debug.log.txt", false, false},
		{"secret", "deep/secret", true, true},
		// anchoring: a slash at the start or in the middle
		{"/build", "build", true, true},
		{"/build", "src/build", true, false},
		{"docs/*.md", "docs/a.md", false, true},
		{"docs/*.md", "x/docs/a.md", false, false},
		{"docs/*.md", "docs/sub/a.md", false, false}, // * does not cross /
		// directory-only
		{"tmp/", "tmp", true, true},
		{"tmp/", "tmp", false, false},
		{"tmp/", "a/tmp", true, true},
		// **
		{"**/vendor", "vendor", true, true},
		{"**/vendor", "a/b/vendor", true, true},
		{"logs/**", "logs/a/b.txt", false, true},
		{"logs/**", "logs", true, false},
		{"a/**/z", "a/z", false, true},
		{"a/**/z", "a/b/c/z", false, true},
		{"a/**/z", "b/a/z", false, false},
		// ? and classes
		{"file?.txt", "file1.txt", false, true},
		{"file?.txt", "file10.txt", false, false},
		{"[abc].txt", "b.txt", false, true},
		{"[!abc].txt", "d.txt", false, true},
		{"[!abc].txt", "a.txt", false, false},
		{"[a-c]x", "bx", false, true},
		// escapes
		{`\#notes`, "#notes", false, true},
		{`\!important`, "!important", false, true},
		{`foo\ `, "foo ", false, true},
		{`a\*b`, "a*b", false, true},
		{`a\*b`, "axb", false, false},
		// regexp metacharacters are literal
		{"a+b(c).txt", "a+b(c).txt", false, true},
		{"a.b", "axb", false, false},
	}
	for _, tt := range tests {
		p, ok, err := Compile(tt.pattern)
		if err != nil || !ok {
			t.Fatalf("Compile(%q): ok=%v err=%v", tt.pattern, ok, err)
		}
		if got := p.Match(tt.path, tt.isDir); got != tt.want {
			t.Errorf("%q matching %q (dir=%v) = %v, want %v", tt.pattern, tt.path, tt.isDir, got, tt.want)
		}
	}
}

func TestCompileSkipsNonPatterns(t *testing.T) {
	for _, line := range []string{"", "   ", "# comment", "/", "!", "\r"} {
		if _, ok, err := Compile(line); ok || err != nil {
			t.Errorf("Compile(%q) = ok %v, err %v", line, ok, err)
		}
	}
	if _, _, err := Compile("[abc"); err == nil {
		t.Error("unterminated class accepted")
	}
}

func TestNegationAndLastMatchWins(t *testing.T) {
	l, err := Parse("", "*.env\n!example.env\nlocal/\n")
	if err != nil {
		t.Fatal(err)
	}
	var m Matcher
	m.Push(l)
	for path, want := range map[string]bool{"prod.env": true, "example.env": false, "x/example.env": false} {
		if got := m.Ignored(path, false); got != want {
			t.Errorf("%s: ignored=%v, want %v", path, got, want)
		}
	}
	if !m.Ignored("local", true) {
		t.Error("local/ not ignored")
	}
}

func TestNestedListsApplyBelowTheirDirectory(t *testing.T) {
	var m Matcher
	root, _ := Parse("", "*.tmp\n")
	sub, _ := Parse("app", "!keep.tmp\n/build\n")
	m.Push(root)
	pop := m.Push(sub)
	cases := map[string]bool{
		"a.tmp":        true,
		"app/a.tmp":    true,
		"app/keep.tmp": false, // the deeper file re-includes it
		"keep.tmp":     true,  // but only below app/
		"app/build":    true,
		"build":        false,
		"application":  false,
	}
	for path, want := range cases {
		if got := m.Ignored(path, path == "app/build" || path == "build"); got != want {
			t.Errorf("%s: ignored=%v, want %v", path, got, want)
		}
	}
	pop()
	if m.Ignored("app/build", true) {
		t.Error("popped list still applies")
	}
}

func TestParseReportsBadLinesButKeepsTheRest(t *testing.T) {
	l, err := Parse("", "good\n[bad\nalso-good\n")
	if err == nil {
		t.Error("no error for [bad")
	}
	if len(l.Patterns) != 2 {
		t.Errorf("%d patterns kept, want 2", len(l.Patterns))
	}
}

func TestReadFile(t *testing.T) {
	dir := t.TempDir()
	if _, ok, err := ReadFile(dir, ""); ok || err != nil {
		t.Fatalf("missing file: ok=%v err=%v", ok, err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "sub", ".gitignore"), []byte("*.out\r\n[x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	l, ok, err := ReadFile(dir, "sub")
	var pe *ParseError
	if !ok || l.Dir != "sub" || len(l.Patterns) != 1 {
		t.Fatalf("ok=%v list=%+v", ok, l)
	}
	if err == nil || !errorsAs(err, &pe) || pe.File != "sub/.gitignore" {
		t.Errorf("error %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "d", ".gitignore"), 0o750); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ReadFile(dir, "d"); err == nil {
		t.Error("a directory named .gitignore should be an error")
	}
}

func TestListMatchFileChecksParentDirectories(t *testing.T) {
	l, err := Parse("", "deploy/\n*.md\n!keep.md\n/build\n")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		path string
		want bool
	}{
		{"deploy/id_rsa", true},
		{"a/deploy/key", true}, // deploy/ is unanchored
		{"deploy", false},      // a file named deploy is not the directory
		{"docs/x.md", true},
		{"docs/keep.md", false},
		{"build/out/x", true},
		{"src/build/x", false},
		{"src/main.go", false},
	}
	for _, tt := range tests {
		if got := l.MatchFile(tt.path); got != tt.want {
			t.Errorf("MatchFile(%q) = %v, want %v", tt.path, got, tt.want)
		}
	}
	if !l.Match("deploy", true) || l.Match("deploy", false) {
		t.Error("Match does not respect isDir")
	}
}
