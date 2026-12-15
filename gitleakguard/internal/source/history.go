package source

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/gitcmd"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/ignore"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// IgnoreHistory is Stats.IgnoreMode for a history scan: committed files are
// scanned whatever .gitignore says, since they are in the repository.
const IgnoreHistory = "history"

// IgnoreStaged is Stats.IgnoreMode for a scan of staged changes.
const IgnoreStaged = "staged"

// commitMarker starts every commit header in the log stream. It begins with
// a control character no diff line can start with (diff lines start with
// '+', '-', ' ', '@', '\' or a header word).
const commitMarker = "\x1eglg\x1f"

// HistoryOptions select the commits to scan.
type HistoryOptions struct {
	Refs        []string // branches, tags or commits; default HEAD
	All         bool     // every ref (branches, tags, remotes)
	Since       string   // passed to git log --since
	MaxCommits  int      // the most recent N commits; 0 means all
	Excludes    []string // gitignore-style globs on repository paths
	MaxFileSize int64    // cap on the bytes one commit adds to one file
	// Staged scans the changes staged for the next commit (the index
	// against HEAD) instead of commits; Refs, All, Since and MaxCommits
	// must be unset. Changes then have no Commit.
	Staged bool
}

// Change is what one commit added to one file.
type Change struct {
	Commit *models.Commit
	Seq    int    // the commit's position, oldest first, from 0
	Path   string // repository-relative, forward slashes
	Chunks []Chunk
}

// Chunk is a run of added lines that are consecutive in the new file.
type Chunk struct {
	StartLine int
	Text      string
}

// History streams the lines each commit added, oldest commit first, calling
// fn for each changed file. It runs one `git log -p`, through the hardened
// runner, in dir (a work tree or bare repository).
//
// Merge commits are shown as git's dense combined diff (--cc): a line counts
// as added by a merge only if it is new relative to every parent, which is
// what a conflict resolution introduced. Lines merged in from a branch were
// scanned at the branch's own commits.
func History(ctx context.Context, dir string, opts HistoryOptions, fn func(Change) error) (Stats, error) {
	stats := Stats{IgnoreMode: IgnoreHistory}
	if opts.Staged {
		stats.IgnoreMode = IgnoreStaged
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	excludes, err := ignore.Parse("", strings.Join(opts.Excludes, "\n"))
	if err != nil {
		return stats, fmt.Errorf("exclude: %w", err)
	}
	args, err := logArgs(ctx, dir, opts)
	if errors.Is(err, errNoCommits) {
		stats.Warnings = append(stats.Warnings, "the repository has no commits yet")
		return stats, nil
	}
	if err != nil {
		return stats, err
	}
	cmd, err := gitcmd.Command(ctx, dir, args...)
	if err != nil {
		return stats, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &limitedWriter{w: &stderr, n: 64 << 10}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return stats, err
	}
	if err := cmd.Start(); err != nil {
		return stats, err
	}
	p := &logParser{opts: opts, excludes: excludes, stats: &stats, fn: fn, started: opts.Staged}
	parseErr := p.parse(bufio.NewReaderSize(out, 64<<10))
	if parseErr != nil {
		_ = cmd.Process.Kill()
		_, _ = io.Copy(io.Discard, out)
	}
	waitErr := cmd.Wait()
	switch {
	case ctx.Err() != nil:
		return stats, ctx.Err()
	case parseErr != nil:
		return stats, parseErr
	case waitErr != nil:
		return stats, fmt.Errorf("git %s: %s", args[0], firstLine(stderr.String(), waitErr.Error()))
	}
	for _, l := range strings.Split(strings.TrimSpace(stderr.String()), "\n") {
		if l != "" {
			stats.Warnings = append(stats.Warnings, "git: "+l)
		}
	}
	return stats, nil
}

var errNoCommits = errors.New("no commits")

// ErrNotARepository is returned when dir is not inside a Git repository.
var ErrNotARepository = errors.New("not a Git repository")

// BadRefError names a branch, tag or commit that does not exist.
type BadRefError struct{ Ref string }

func (e *BadRefError) Error() string {
	return fmt.Sprintf("%q is not a branch, tag or commit in this repository", e.Ref)
}

// logArgs validates the options against the repository and builds the
// git log command line. User values are only ever passed as `--opt=value`
// or after --end-of-options, so none can become an option.
func logArgs(ctx context.Context, dir string, opts HistoryOptions) ([]string, error) {
	if _, err := gitcmd.Output(ctx, dir, "rev-parse", "--git-dir"); err != nil {
		if errors.Is(err, gitcmd.ErrNoGit) || ctx.Err() != nil {
			return nil, err
		}
		return nil, ErrNotARepository
	}
	if opts.All && len(opts.Refs) > 0 {
		return nil, errors.New("give refs or all refs, not both")
	}
	if opts.Staged {
		if opts.All || len(opts.Refs) > 0 || opts.Since != "" || opts.MaxCommits > 0 {
			return nil, errors.New("staged changes are not selected by refs, dates or counts")
		}
		// The index against HEAD, or against the empty tree before the
		// first commit: exactly what the next commit will add.
		return []string{
			"diff", "--cached", "-U0", "-M",
			"--no-color", "--no-ext-diff", "--no-textconv", "--no-abbrev",
			"--src-prefix=a/", "--dst-prefix=b/", "--",
		}, nil
	}
	refs := opts.Refs
	if !opts.All {
		if len(refs) == 0 {
			if _, err := gitcmd.Output(ctx, dir, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); err != nil {
				return nil, errNoCommits
			}
			refs = []string{"HEAD"}
		}
		for _, r := range refs {
			if r == "" || strings.HasPrefix(r, "-") {
				return nil, &BadRefError{r}
			}
			if _, err := gitcmd.Output(ctx, dir, "rev-parse", "--verify", "--quiet", "--end-of-options", r+"^{commit}"); err != nil {
				if ctx.Err() != nil {
					return nil, ctx.Err()
				}
				return nil, &BadRefError{r}
			}
		}
	}
	args := []string{
		"log", "-p", "-U0", "--cc", "-M",
		"--no-color", "--no-ext-diff", "--no-textconv", "--no-abbrev", "--no-notes",
		"--src-prefix=a/", "--dst-prefix=b/", "--encoding=UTF-8",
		"--topo-order", "--reverse",
		"--format=" + commitMarker + "%H%x1f%an%x1f%ae%x1f%aI%x1f%s",
	}
	if opts.Since != "" {
		args = append(args, "--since="+opts.Since)
	}
	if opts.MaxCommits > 0 {
		args = append(args, "--max-count="+strconv.Itoa(opts.MaxCommits))
	}
	if opts.All {
		return append(args, "--all", "--"), nil
	}
	args = append(args, "--end-of-options")
	args = append(args, refs...)
	return append(args, "--"), nil
}

// logParser is a state machine over `git log -p -U0 --cc` output.
type logParser struct {
	opts     HistoryOptions
	excludes ignore.List
	stats    *Stats
	fn       func(Change) error

	commit  *models.Commit
	started bool // a commit header was seen, or staged changes need none
	seq     int
	inHunk  bool
	parents int // columns of +/-/space before a content line: 1, or n for a merge's combined diff

	file     *Change // nil when the current file is skipped
	fileSkip string
	added    []addedLine
	size     int64
	newLine  int // line number in the new file of the next result line
}

type addedLine struct {
	n    int
	text string
}

func (p *logParser) parse(r *bufio.Reader) error {
	p.seq = -1
	for {
		line, long, err := readLine(r, p.opts.MaxFileSize)
		if len(line) > 0 || long {
			if perr := p.line(line, long); perr != nil {
				return perr
			}
		}
		if errors.Is(err, io.EOF) {
			return p.flush()
		}
		if err != nil {
			return err
		}
	}
}

func (p *logParser) line(b []byte, long bool) error {
	switch {
	case bytes.HasPrefix(b, []byte(commitMarker)):
		if err := p.flush(); err != nil {
			return err
		}
		return p.header(string(b[len(commitMarker):]))
	case bytes.HasPrefix(b, []byte("diff --git ")), bytes.HasPrefix(b, []byte("diff --cc ")),
		bytes.HasPrefix(b, []byte("diff --combined ")):
		if err := p.flush(); err != nil {
			return err
		}
		p.inHunk, p.file, p.fileSkip, p.parents = false, nil, "", 1
		if bytes.HasPrefix(b, []byte("diff --git ")) {
			return nil
		}
		// A combined diff names the file once, on this line.
		p.parents = 0 // set from the first hunk header
		return nil
	case !p.started:
		return nil // nothing before the first commit header
	case !p.inHunk:
		return p.fileHeader(b)
	case bytes.HasPrefix(b, []byte("@@")):
		return p.hunk(b)
	default:
		p.content(b, long)
		return nil
	}
}

func (p *logParser) header(s string) error {
	f := strings.SplitN(s, "\x1f", 5)
	if len(f) != 5 {
		return fmt.Errorf("git log: unexpected commit header %q", s)
	}
	date, err := time.Parse(time.RFC3339, f[3])
	if err != nil {
		return fmt.Errorf("git log: commit %s: bad date %q", f[0], f[3])
	}
	p.seq++
	p.started = true
	p.stats.Commits++
	p.commit = &models.Commit{SHA: f[0], Author: f[1], Email: f[2], Date: date.UTC(), Message: f[4]}
	return nil
}

// fileHeader handles the lines between "diff ..." and the first hunk.
func (p *logParser) fileHeader(b []byte) error {
	s := string(b)
	switch {
	case strings.HasPrefix(s, "Binary files "):
		p.skipFile(SkipBinary)
	case strings.HasPrefix(s, "+++ "):
		path, err := diffPath(strings.TrimSuffix(s[4:], "\r"))
		if err != nil {
			return err
		}
		if path == "" { // +++ /dev/null: a deletion adds nothing
			p.fileSkip = "deleted"
			return nil
		}
		if p.excludes.MatchFile(path) {
			p.skipFile(SkipExcluded)
			return nil
		}
		p.file = &Change{Commit: p.commit, Seq: p.seq, Path: path}
	case strings.HasPrefix(s, "@@"):
		return p.hunk(b)
	}
	return nil
}

func (p *logParser) skipFile(reason string) {
	if p.fileSkip == "" {
		p.stats.Skip(reason)
	}
	p.fileSkip, p.file = reason, nil
}

// hunk parses "@@ -a,b +c,d @@ ..." or, for a merge with n parents,
// "@@@ -a,b -c,d +e,f @@@" (n+1 at-signs); c or e is where the new file's
// lines start.
func (p *logParser) hunk(b []byte) error {
	p.inHunk = true
	s := string(b)
	ats := len(s) - len(strings.TrimLeft(s, "@"))
	fields := strings.Fields(s[ats:])
	plus := -1
	for i, f := range fields {
		if strings.HasPrefix(f, "+") {
			plus = i
			break
		}
		if strings.HasPrefix(f, "@") {
			break
		}
	}
	if ats < 2 || plus < 0 {
		return fmt.Errorf("git log: unexpected hunk header %q", s)
	}
	start, _, _ := strings.Cut(fields[plus][1:], ",")
	n, err := strconv.Atoi(start)
	if err != nil {
		return fmt.Errorf("git log: unexpected hunk header %q", s)
	}
	p.parents = ats - 1
	p.newLine = n
	return nil
}

// content handles a line inside a hunk. Its first p.parents characters say,
// per parent, whether it was added (+), removed (-) or kept (space).
func (p *logParser) content(b []byte, long bool) {
	if len(b) == 0 || b[0] == '\\' { // "\ No newline at end of file"
		return
	}
	if p.parents < 1 || len(b) < p.parents {
		return
	}
	prefix := b[:p.parents]
	if bytes.IndexByte(prefix, '-') >= 0 {
		return // removed: not in the new file
	}
	n := p.newLine
	p.newLine++
	if bytes.Count(prefix, []byte{'+'}) != p.parents || p.file == nil {
		return // in the new file but not new relative to every parent, or file skipped
	}
	if long {
		p.skipFile(SkipTooLarge)
		return
	}
	text := string(b[p.parents:])
	p.size += int64(len(text)) + 1
	if p.size > p.opts.MaxFileSize {
		p.skipFile(SkipTooLarge)
		return
	}
	p.added = append(p.added, addedLine{n, text})
}

// flush hands the current file's added lines, grouped into runs of
// consecutive lines, to fn.
func (p *logParser) flush() error {
	defer func() {
		p.file, p.fileSkip, p.added, p.size, p.inHunk = nil, "", p.added[:0], 0, false
	}()
	if p.file == nil || len(p.added) == 0 {
		return nil
	}
	var chunks []Chunk
	var lines []string
	start := 0
	for i, a := range p.added {
		if i > 0 && a.n != p.added[i-1].n+1 {
			chunks = append(chunks, Chunk{StartLine: start, Text: strings.ToValidUTF8(strings.Join(lines, "\n"), "�")})
			lines = lines[:0]
		}
		if len(lines) == 0 {
			start = a.n
		}
		lines = append(lines, a.text)
	}
	chunks = append(chunks, Chunk{StartLine: start, Text: strings.ToValidUTF8(strings.Join(lines, "\n"), "�")})
	p.file.Chunks = chunks
	p.stats.Files++
	p.stats.Bytes += p.size
	return p.fn(*p.file)
}

// diffPath returns the path from a "+++ b/path" header value, unquoting
// git's C-style quoting; "" for /dev/null.
func diffPath(s string) (string, error) {
	if s == "/dev/null" {
		return "", nil
	}
	if strings.HasPrefix(s, `"`) {
		u, err := strconv.Unquote(s)
		if err != nil {
			return "", fmt.Errorf("git log: cannot unquote path %s", s)
		}
		s = u
	}
	if !strings.HasPrefix(s, "b/") {
		return "", fmt.Errorf("git log: unexpected path %q", s)
	}
	return s[2:], nil
}

// keepOfLongLine is how much of an over-long line readLine keeps: enough to
// tell a commit header, a diff header or an added line apart.
const keepOfLongLine = 4096

// readLine reads one line without its newline. A line longer than limit is
// consumed in full but only its first keepOfLongLine bytes are returned,
// with long set.
func readLine(r *bufio.Reader, limit int64) (line []byte, long bool, err error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		switch {
		case long:
			if room := keepOfLongLine - len(buf); room > 0 {
				buf = append(buf, chunk[:min(room, len(chunk))]...)
			}
		case int64(len(buf)+len(chunk)) > limit+1:
			long = true
			buf = append(buf, chunk...)
			buf = buf[:min(len(buf), keepOfLongLine)]
		default:
			buf = append(buf, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return bytes.TrimSuffix(buf, []byte("\n")), long, err
	}
}

func firstLine(s, fallback string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return fallback
	}
	l, _, _ := strings.Cut(s, "\n")
	return strings.TrimPrefix(l, "fatal: ")
}

// limitedWriter keeps the first n bytes written to it and drops the rest.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(b []byte) (int, error) {
	if l.n > 0 {
		k := min(len(b), l.n)
		_, _ = l.w.Write(b[:k])
		l.n -= k
	}
	return len(b), nil
}
