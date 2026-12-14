package source

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

// parseStream runs the log parser on a synthetic git log stream.
func parseStream(t *testing.T, stream string, opts HistoryOptions) ([]Change, Stats, error) {
	t.Helper()
	if opts.MaxFileSize == 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	var changes []Change
	stats := Stats{}
	p := &logParser{opts: opts, stats: &stats, fn: func(c Change) error {
		changes = append(changes, c)
		return nil
	}}
	err := p.parse(bufio.NewReader(strings.NewReader(stream)))
	return changes, stats, err
}

func header(sha, msg string) string {
	return commitMarker + sha + "\x1fAnn\x1fann@example.test\x1f2026-03-04T05:06:07+02:00\x1f" + msg + "\n\n"
}

func TestParserHandlesHunksAndRuns(t *testing.T) {
	stream := header("c1", "first") +
		"diff --git a/x.txt b/x.txt\nnew file mode 100644\nindex 0000000..1111111\n--- /dev/null\n+++ b/x.txt\n" +
		"@@ -0,0 +1,3 @@\n+one\n+two\n+three\n" +
		header("c2", "second") +
		"diff --git a/x.txt b/x.txt\nindex 1111111..2222222 100644\n--- a/x.txt\n+++ b/x.txt\n" +
		"@@ -2 +2,2 @@ one\n-two\n+TWO\n+two-and-a-half\n@@ -10,0 +12 @@\n+twelve\n\\ No newline at end of file\n"
	changes, stats, err := parseStream(t, stream, HistoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || stats.Commits != 2 || stats.Files != 2 {
		t.Fatalf("%d changes, stats %+v", len(changes), stats)
	}
	c := changes[0]
	if c.Path != "x.txt" || c.Seq != 0 || c.Commit.SHA != "c1" || len(c.Chunks) != 1 ||
		c.Chunks[0] != (Chunk{StartLine: 1, Text: "one\ntwo\nthree"}) {
		t.Errorf("first change %+v", c)
	}
	if got := c.Commit.Date.Format("2006-01-02T15:04:05Z07:00"); got != "2026-03-04T03:06:07Z" {
		t.Errorf("date not in UTC: %s", got)
	}
	c = changes[1]
	want := []Chunk{{2, "TWO\ntwo-and-a-half"}, {12, "twelve"}}
	if c.Seq != 1 || len(c.Chunks) != 2 || c.Chunks[0] != want[0] || c.Chunks[1] != want[1] {
		t.Errorf("second change %+v", c.Chunks)
	}
}

func TestParserTellsContentFromHeaders(t *testing.T) {
	// Added lines that look like headers, a commit message that looks like
	// a diff, and content containing the field separator.
	stream := header("c1", "diff --git a/evil b/evil") +
		"diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ -1,0 +1,4 @@\n" +
		"++++ b/not-a-path\n+@@ -9 +9 @@\n+diff --git a/y b/y\n+a\x1fb\x1ec\n"
	changes, _, err := parseStream(t, stream, HistoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Path != "x" || changes[0].Commit.Message != "diff --git a/evil b/evil" {
		t.Fatalf("%+v", changes)
	}
	if want := "+++ b/not-a-path\n@@ -9 +9 @@\ndiff --git a/y b/y\na\x1fb\x1ec"; changes[0].Chunks[0].Text != want {
		t.Errorf("text %q", changes[0].Chunks[0].Text)
	}
}

func TestParserCombinedDiff(t *testing.T) {
	stream := header("m1", "merge") +
		"diff --cc f.txt\nindex a,b..c\n--- a/f.txt\n+++ b/f.txt\n" +
		"@@@ -2,1 -2,1 +2,3 @@@\n- MAIN\n -SIDE\n++EVIL\n + from side\n++EVIL2\n"
	changes, _, err := parseStream(t, stream, HistoryOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Only lines new relative to both parents, at their result line numbers:
	// EVIL is line 2, " + from side" is line 3 (not new), EVIL2 is line 4.
	want := []Chunk{{2, "EVIL"}, {4, "EVIL2"}}
	if len(changes) != 1 || len(changes[0].Chunks) != 2 || changes[0].Chunks[0] != want[0] || changes[0].Chunks[1] != want[1] {
		t.Errorf("%+v", changes)
	}
}

func TestParserPathsAndSkips(t *testing.T) {
	stream := header("c1", "m") +
		"diff --git \"a/sp ace\\tq\\\"x\" \"b/sp ace\\tq\\\"x\"\n--- /dev/null\n+++ \"b/sp ace\\tq\\\"x\"\n@@ -0,0 +1 @@\n+k\n" +
		"diff --git a/ünï.txt b/ünï.txt\n--- /dev/null\n+++ b/ünï.txt\n@@ -0,0 +1 @@\n+k\n" +
		"diff --git a/gone b/gone\ndeleted file mode 100644\n--- a/gone\n+++ /dev/null\n@@ -1 +0,0 @@\n-k\n" +
		"diff --git a/img.png b/img.png\nBinary files /dev/null and b/img.png differ\n" +
		"diff --git a/vendor/v.txt b/vendor/v.txt\n--- /dev/null\n+++ b/vendor/v.txt\n@@ -0,0 +1 @@\n+k\n" +
		"diff --git a/old b/new\nsimilarity index 100%\nrename from old\nrename to new\n"
	changes, stats, err := parseStream(t, stream, HistoryOptions{Excludes: nil})
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, c := range changes {
		paths = append(paths, c.Path)
	}
	if strings.Join(paths, "|") != "sp ace\tq\"x|ünï.txt|vendor/v.txt" || stats.Skipped[SkipBinary] != 1 {
		t.Errorf("paths %q, stats %+v", paths, stats)
	}
}

func TestParserSizeLimits(t *testing.T) {
	long := strings.Repeat("x", 300)
	stream := header("c1", "m") +
		"diff --git a/a b/a\n--- /dev/null\n+++ b/a\n@@ -0,0 +1 @@\n+" + long + "\n" + // one line over the cap
		"diff --git a/b b/b\n--- /dev/null\n+++ b/b\n@@ -0,0 +1,3 @@\n+" + long[:90] + "\n+" + long[:90] + "\n+" + long[:90] + "\n" + // total over
		"diff --git a/c b/c\n--- /dev/null\n+++ b/c\n@@ -0,0 +1 @@\n+fine\n"
	changes, stats, err := parseStream(t, stream, HistoryOptions{MaxFileSize: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 1 || changes[0].Path != "c" || stats.Skipped[SkipTooLarge] != 2 {
		t.Errorf("%+v %+v", changes, stats)
	}
}

func TestLongCommitHeaderStillStartsACommit(t *testing.T) {
	stream := header("c1", "m") + "diff --git a/x b/x\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+one\n" +
		header("c2", strings.Repeat("s", 500)) + "diff --git a/y b/y\n--- /dev/null\n+++ b/y\n@@ -0,0 +1 @@\n+two\n"
	changes, _, err := parseStream(t, stream, HistoryOptions{MaxFileSize: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 2 || changes[1].Commit.SHA != "c2" || len(changes[1].Commit.Message) != 500 {
		t.Errorf("%+v", changes)
	}
}

func TestParserRejectsMalformedInput(t *testing.T) {
	for name, stream := range map[string]string{
		"short header": commitMarker + "sha\x1fname\n",
		"bad date":     commitMarker + "sha\x1fn\x1fe\x1fyesterday\x1fmsg\n",
		"bad hunk":     header("c", "m") + "diff --git a/x b/x\n--- a/x\n+++ b/x\n@@ nonsense @@\n",
		"bad path":     header("c", "m") + "diff --git a/x b/x\n--- a/x\n+++ x\n",
		"bad quoting":  header("c", "m") + "diff --git a/x b/x\n--- a/x\n+++ \"b/x\n",
	} {
		if _, _, err := parseStream(t, stream, HistoryOptions{}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParserStopsWhenTheCallbackFails(t *testing.T) {
	stream := header("c1", "m") + "diff --git a/x b/x\n--- /dev/null\n+++ b/x\n@@ -0,0 +1 @@\n+k\n"
	stats := Stats{}
	p := &logParser{opts: HistoryOptions{MaxFileSize: 100}, stats: &stats, fn: func(Change) error { return errStop }}
	if err := p.parse(bufio.NewReader(strings.NewReader(stream))); !errors.Is(err, errStop) {
		t.Errorf("error %v", err)
	}
}

var errStop = errorString("stop")

type errorString string

func (e errorString) Error() string { return string(e) }

func TestReadLineAndHelpers(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("y", 50)+"\nshort\nlast"), 16)
	line, long, err := readLine(r, 20)
	if len(line) != 50 || !long || err != nil { // kept: under keepOfLongLine
		t.Errorf("long line: %q %v %v", line, long, err)
	}
	if line, long, _ = readLine(r, 20); string(line) != "short" || long {
		t.Errorf("short: %q", line)
	}
	if line, _, err = readLine(r, 20); string(line) != "last" || err == nil {
		t.Errorf("last: %q %v", line, err)
	}
	if firstLine("", "fallback") != "fallback" || firstLine("fatal: bad\nmore", "") != "bad" {
		t.Error("firstLine")
	}
	var b strings.Builder
	w := &limitedWriter{w: &b, n: 3}
	if n, _ := w.Write([]byte("hello")); n != 5 || b.String() != "hel" {
		t.Errorf("limitedWriter %q", b.String())
	}
	if (&BadRefError{"x"}).Error() == "" {
		t.Error("BadRefError")
	}
}
