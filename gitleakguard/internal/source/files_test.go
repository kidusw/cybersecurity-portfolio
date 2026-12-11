package source

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/corpus"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/gitcmd"
)

func write(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func paths(files []File) []string {
	out := make([]string, len(files))
	for i, f := range files {
		out[i] = f.Path
	}
	return out
}

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := gitcmd.Output(context.Background(), dir, args...)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// tree is a layout that exercises the ignore rules.
var tree = map[string]string{
	".gitignore":             "*.log\n/build/\nnode_modules/\n!keep.log\nsecrets/*\n!secrets/README.md\n",
	"app.py":                 "print('hi')\n",
	"debug.log":              "x\n",
	"keep.log":               "x\n",
	"build/out.txt":          "x\n",
	"src/build/gen.go":       "package build\n", // /build is anchored: this one stays
	"node_modules/a/i.js":    "x\n",
	"secrets/key.pem":        "x\n",
	"secrets/README.md":      "x\n",
	"src/.gitignore":         "*.tmp\n!important.tmp\n",
	"src/a.tmp":              "x\n",
	"src/important.tmp":      "x\n",
	"a.tmp":                  "x\n", // src/.gitignore does not apply here
	"docs/guide.md":          "x\n",
	"docs/drafts/.gitignore": "*\n",
	"docs/drafts/x.md":       "x\n",
}

var treeWant = []string{
	".gitignore", "a.tmp", "app.py", "docs/guide.md", "keep.log",
	"secrets/README.md", "src/.gitignore", "src/build/gen.go", "src/important.tmp",
}

func TestWalkAppliesGitignoreOutsideARepository(t *testing.T) {
	root := t.TempDir()
	write(t, root, tree)
	files, stats, err := Walk(context.Background(), root, Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	if stats.IgnoreMode != IgnoreFiles {
		t.Errorf("mode %s", stats.IgnoreMode)
	}
	if got := paths(files); !slices.Equal(got, treeWant) {
		t.Errorf("got  %v\nwant %v", got, treeWant)
	}
	if stats.Files != len(treeWant) || stats.Skipped[SkipIgnored] == 0 {
		t.Errorf("stats %+v", stats)
	}
}

// TestOwnMatcherAgreesWithGit runs git on the same tree: the files git
// lists as untracked-and-not-ignored must be exactly what the walk keeps.
func TestOwnMatcherAgreesWithGit(t *testing.T) {
	needGit(t)
	root := t.TempDir()
	write(t, root, tree)
	git(t, root, "init", "-q")
	git(t, root, "config", "core.excludesFile", os.DevNull) // no global excludes
	out := git(t, root, "ls-files", "-z", "--others", "--exclude-standard")
	gitFiles := strings.Split(strings.TrimSuffix(out, "\x00"), "\x00")
	slices.Sort(gitFiles)

	files, _, err := Walk(context.Background(), root, Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	if own := paths(files); !slices.Equal(own, gitFiles) {
		t.Errorf("own matcher %v\ngit          %v", own, gitFiles)
	}
	files, stats, err := Walk(context.Background(), root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if stats.IgnoreMode != IgnoreGit || !slices.Equal(paths(files), gitFiles) {
		t.Errorf("git mode (%s) %v", stats.IgnoreMode, paths(files))
	}
}

func TestWalkInsideARepositoryUsesGit(t *testing.T) {
	needGit(t)
	root := t.TempDir()
	write(t, root, map[string]string{".gitignore": "*.log\n", "a.txt": "a\n", "tracked.log": "t\n", "new.txt": "n\n", "x.log": "x\n"})
	git(t, root, "init", "-q")
	git(t, root, "add", ".gitignore", "a.txt")
	git(t, root, "add", "-f", "tracked.log") // tracked files are scanned even if ignored
	write(t, root, map[string]string{".git/info/exclude": "new.txt\n"})
	files, stats, err := Walk(context.Background(), root, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".gitignore", "a.txt", "tracked.log"}; !slices.Equal(paths(files), want) {
		t.Errorf("got %v, want %v (mode %s)", paths(files), want, stats.IgnoreMode)
	}
	// A tracked file deleted from disk is listed by git but cannot be read.
	if err := os.Remove(filepath.Join(root, "a.txt")); err != nil {
		t.Fatal(err)
	}
	files, stats, err = Walk(context.Background(), root, Options{})
	if err != nil || slices.Contains(paths(files), "a.txt") || stats.Skipped[SkipMissing] != 1 {
		t.Errorf("deleted file: %v %+v %v", paths(files), stats, err)
	}
	// A subdirectory of a repository is scanned with paths relative to it.
	write(t, root, map[string]string{"sub/b.txt": "b\n"})
	files, _, err = Walk(context.Background(), filepath.Join(root, "sub"), Options{})
	if err != nil || !slices.Equal(paths(files), []string{"b.txt"}) {
		t.Errorf("subdirectory: %v %v", paths(files), err)
	}
}

func TestNoGitIgnoreScansEverythingButDotGit(t *testing.T) {
	needGit(t)
	root := t.TempDir()
	write(t, root, map[string]string{".gitignore": "*.log\n", "a.log": "a\n", "b.txt": "b\n"})
	git(t, root, "init", "-q")
	files, stats, err := Walk(context.Background(), root, Options{NoGitIgnore: true})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".gitignore", "a.log", "b.txt"}; !slices.Equal(paths(files), want) || stats.IgnoreMode != IgnoreNone {
		t.Errorf("got %v (%s)", paths(files), stats.IgnoreMode)
	}
}

func TestExcludes(t *testing.T) {
	needGit(t)
	files := map[string]string{"a.go": "", "vendor/x.go": "", "src/vendor/y.go": "", "testdata/z.txt": "", "b_test.go": ""}
	want := []string{"a.go", "src/vendor/y.go"}
	excludes := []string{"/vendor/", "testdata", "*_test.go"}
	for _, inRepo := range []bool{false, true} {
		root := t.TempDir()
		write(t, root, files)
		if inRepo {
			git(t, root, "init", "-q")
		}
		got, stats, err := Walk(context.Background(), root, Options{Excludes: excludes, NoGit: !inRepo})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(paths(got), want) || stats.Skipped[SkipExcluded] == 0 {
			t.Errorf("in repo %v: got %v %+v", inRepo, paths(got), stats.Skipped)
		}
	}
	if _, _, err := Walk(context.Background(), t.TempDir(), Options{Excludes: []string{"[bad"}}); err == nil {
		t.Error("bad exclude accepted")
	}
}

func TestSizeLimitAndSingleFile(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"small.txt": "12345", "big.txt": strings.Repeat("x", 100)})
	files, stats, err := Walk(context.Background(), root, Options{MaxFileSize: 50, NoGit: true})
	if err != nil || !slices.Equal(paths(files), []string{"small.txt"}) || stats.Skipped[SkipTooLarge] != 1 {
		t.Errorf("%v %+v %v", paths(files), stats, err)
	}
	files, stats, err = Walk(context.Background(), filepath.Join(root, "small.txt"), Options{})
	if err != nil || len(files) != 1 || files[0].Path != "small.txt" || stats.Bytes != 5 {
		t.Errorf("single file: %+v %+v %v", files, stats, err)
	}
	files, stats, _ = Walk(context.Background(), filepath.Join(root, "big.txt"), Options{MaxFileSize: 50})
	if len(files) != 0 || stats.Skipped[SkipTooLarge] != 1 {
		t.Errorf("single big file: %+v", stats)
	}
	if _, _, err := Walk(context.Background(), filepath.Join(root, "missing"), Options{}); err == nil {
		t.Error("missing root accepted")
	}
}

func TestSymlinksAreNotFollowed(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	write(t, outside, map[string]string{"secret.txt": "x"})
	write(t, root, map[string]string{"a.txt": "a"})
	if err := os.Symlink(filepath.Join(outside, "secret.txt"), filepath.Join(root, "link.txt")); err != nil {
		t.Skipf("cannot create symlinks here: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "linkdir")); err != nil {
		t.Skipf("cannot create directory symlinks here: %v", err)
	}
	files, stats, err := Walk(context.Background(), root, Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(paths(files), []string{"a.txt"}) || stats.Skipped[SkipSymlink] != 2 {
		t.Errorf("%v %+v", paths(files), stats.Skipped)
	}
}

func TestWalkStopsWhenCancelled(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{"a": "", "b": ""})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := Walk(ctx, root, Options{NoGit: true}); err == nil {
		t.Error("cancelled walk succeeded")
	}
}

func TestUnreadableDirectoryIsAWarning(t *testing.T) {
	if runtime.GOOS == "windows" || os.Getuid() == 0 {
		t.Skip("permissions are not enforced here")
	}
	root := t.TempDir()
	write(t, root, map[string]string{"ok.txt": "", "locked/x.txt": ""})
	if err := os.Chmod(filepath.Join(root, "locked"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(root, "locked"), 0o750) })
	files, stats, err := Walk(context.Background(), root, Options{NoGit: true})
	if err != nil || !slices.Equal(paths(files), []string{"ok.txt"}) || len(stats.Warnings) == 0 {
		t.Errorf("%v %+v %v", paths(files), stats, err)
	}
}

func TestBadGitignoreLineIsAWarning(t *testing.T) {
	root := t.TempDir()
	write(t, root, map[string]string{".gitignore": "[oops\n*.log\n", "a.log": "", "b.txt": ""})
	files, stats, err := Walk(context.Background(), root, Options{NoGit: true})
	if err != nil || !slices.Equal(paths(files), []string{".gitignore", "b.txt"}) || len(stats.Warnings) != 1 {
		t.Errorf("%v %+v %v", paths(files), stats, err)
	}
}

func TestCorpusIsWalkedInFull(t *testing.T) {
	root := t.TempDir()
	c := corpus.Default()
	if err := c.Write(root); err != nil {
		t.Fatal(err)
	}
	files, _, err := Walk(context.Background(), root, Options{NoGit: true})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(paths(files), c.Paths()) {
		t.Errorf("got %v, want %v", paths(files), c.Paths())
	}
	for _, f := range files {
		text, skip, err := Read(f)
		if err != nil || skip != "" || text != c.Files[f.Path] {
			t.Errorf("%s: skip=%q err=%v", f.Path, skip, err)
		}
	}
}

func TestDecode(t *testing.T) {
	utf16le := []byte{0xFF, 0xFE, 'k', 0, '=', 0, 'v', 0}
	utf16be := []byte{0xFE, 0xFF, 0, 'k', 0, '=', 0, 'v'}
	tests := []struct {
		name string
		in   []byte
		text string
		skip string
	}{
		{"plain", []byte("a=b\n"), "a=b\n", ""},
		{"utf-8 bom", append([]byte{0xEF, 0xBB, 0xBF}, "a=b"...), "a=b", ""},
		{"utf-16le", utf16le, "k=v", ""},
		{"utf-16be", utf16be, "k=v", ""},
		{"binary", []byte("PK\x03\x04\x00\x00rest"), "", SkipBinary},
		{"nul after the sniff window", append([]byte(strings.Repeat("a", binarySniff)), 0), strings.Repeat("a", binarySniff) + "\x00", ""},
		{"latin-1", []byte("pass=caf\xe9"), "pass=caf�", ""},
		{"empty", nil, "", ""},
	}
	for _, tt := range tests {
		text, skip, err := Decode(tt.in)
		if err != nil || text != tt.text || skip != tt.skip {
			t.Errorf("%s: got %q %q %v", tt.name, text, skip, err)
		}
	}
	if _, skip, err := Read(File{Abs: filepath.Join(t.TempDir(), "missing")}); err == nil || skip != SkipError {
		t.Error("missing file read")
	}
}
