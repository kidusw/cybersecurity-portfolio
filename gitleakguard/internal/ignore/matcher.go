package ignore

import (
	"bufio"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// List is the patterns of one .gitignore file, or one set of excludes,
// together with the directory (relative to the scan root, "" for the root)
// they apply to.
type List struct {
	Dir      string
	Patterns []Pattern
}

// Parse compiles the lines of a .gitignore file. A line that is not a valid
// pattern is skipped, as git skips it, and reported in the returned error.
func Parse(dir, text string) (List, error) {
	l := List{Dir: dir}
	var errs []error
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		p, ok, err := Compile(sc.Text())
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if ok {
			l.Patterns = append(l.Patterns, p)
		}
	}
	return l, errors.Join(append(errs, sc.Err())...)
}

// Match reports whether the list's last pattern that matches rel (relative
// to the list's directory) excludes it.
func (l List) Match(rel string, isDir bool) bool {
	ex := false
	for _, p := range l.Patterns {
		if p.Match(rel, isDir) {
			ex = !p.Negate
		}
	}
	return ex
}

// MatchFile reports whether a file path, or any directory above it, matches,
// for checking listed paths (from git, or findings) rather than walking.
func (l List) MatchFile(rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if l.Match(strings.Join(parts[:i], "/"), true) {
			return true
		}
	}
	return l.Match(rel, false)
}

// Matcher decides whether paths are ignored, given the lists that apply.
// Lists are consulted in order (root first, deepest last) and within a list
// the last matching pattern wins, as in git.
type Matcher struct {
	lists []List
}

// Push adds a list (a deeper directory's .gitignore) and returns a function
// that removes it again, for use while walking a tree.
func (m *Matcher) Push(l List) (pop func()) {
	m.lists = append(m.lists, l)
	n := len(m.lists)
	return func() { m.lists = m.lists[:n-1] }
}

// Ignored reports whether rel (slash-separated, relative to the scan root)
// is ignored. The caller must not ask about paths inside an ignored
// directory: as in git, such a directory is not entered at all, and nothing
// in it can be re-included.
func (m *Matcher) Ignored(rel string, isDir bool) bool {
	ignored := false
	for _, l := range m.lists {
		sub, ok := within(l.Dir, rel)
		if !ok {
			continue
		}
		for _, p := range l.Patterns {
			if p.Match(sub, isDir) {
				ignored = !p.Negate
			}
		}
	}
	return ignored
}

// within returns rel relative to dir, if rel is inside dir.
func within(dir, rel string) (string, bool) {
	if dir == "" {
		return rel, true
	}
	if strings.HasPrefix(rel, dir+"/") {
		return rel[len(dir)+1:], true
	}
	return "", false
}

// ReadFile loads the .gitignore in the directory dir (relative to root), if
// there is one.
func ReadFile(root, dir string) (List, bool, error) {
	// G304: reading the .gitignore files of the tree being scanned is the job.
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(dir), ".gitignore")) //nolint:gosec // see above
	if errors.Is(err, fs.ErrNotExist) {
		return List{}, false, nil
	}
	if err != nil {
		return List{}, false, err
	}
	l, err := Parse(dir, string(data))
	if err != nil {
		err = &ParseError{File: path.Join(dir, ".gitignore"), Err: err}
	}
	return l, true, err
}

// ParseError reports bad lines in a .gitignore. The valid lines still apply.
type ParseError struct {
	File string
	Err  error
}

func (e *ParseError) Error() string { return e.File + ": " + e.Err.Error() }
func (e *ParseError) Unwrap() error { return e.Err }
