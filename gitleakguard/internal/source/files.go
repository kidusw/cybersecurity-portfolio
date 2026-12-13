// Package source finds the text to scan: files in a directory tree (this
// file) and, from milestone 4, the lines added in a repository's history.
package source

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/gitcmd"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/ignore"
)

// DefaultMaxFileSize is the default for Options.MaxFileSize: 1 MiB.
const DefaultMaxFileSize = 1 << 20

// binarySniff is how many leading bytes are checked for NUL, as git does.
const binarySniff = 8000

// Reasons a file is skipped, as counted in Stats.Skipped.
const (
	SkipIgnored  = "ignored"   // .gitignore or git's exclude rules
	SkipExcluded = "excluded"  // --exclude or config excludes
	SkipSymlink  = "symlink"   // never followed
	SkipTooLarge = "too-large" // over MaxFileSize
	SkipBinary   = "binary"    // NUL byte in the first 8000 bytes
	SkipSpecial  = "special"   // device, pipe, socket
	SkipMissing  = "missing"   // listed by git but not on disk (deleted, not committed)
	SkipError    = "unreadable"
)

// How ignore rules were applied, as reported in Stats.IgnoreMode.
const (
	IgnoreGit   = "git"       // asked git: exact git semantics, nested files, global excludes
	IgnoreFiles = "gitignore" // own matcher over the .gitignore files in the tree
	IgnoreNone  = "none"      // --no-git-ignore
)

// Options control the walk.
type Options struct {
	Excludes    []string // gitignore-style globs, relative to the root
	MaxFileSize int64    // 0 means DefaultMaxFileSize
	NoGitIgnore bool     // scan ignored files too
	NoGit       bool     // never ask git, even inside a work tree
}

// File is a file to scan.
type File struct {
	Path string // relative to the scan root, forward slashes
	Abs  string // absolute path on disk
	Size int64
}

// Stats counts what the walk saw.
type Stats struct {
	Files int   `json:"files"` // files read and scanned
	Bytes int64 `json:"bytes"`
	// Skipped counts entries passed over, by reason. A directory pruned
	// by an ignore or exclude rule counts once, not once per file in it;
	// inside a Git work tree, git does not list ignored files at all, so
	// they are not counted.
	Skipped    map[string]int `json:"skipped"`
	IgnoreMode string         `json:"ignore_mode"`
	Warnings   []string       `json:"warnings,omitempty"`
}

// Skip counts a file skipped for reason.
func (s *Stats) Skip(reason string) {
	if s.Skipped == nil {
		s.Skipped = map[string]int{}
	}
	s.Skipped[reason]++
}

// Walk lists the files under root to scan, sorted by path.
func Walk(ctx context.Context, root string, opts Options) ([]File, Stats, error) {
	var stats Stats
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, stats, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, stats, err
	}
	if opts.MaxFileSize <= 0 {
		opts.MaxFileSize = DefaultMaxFileSize
	}
	excludes, err := ignore.Parse("", strings.Join(opts.Excludes, "\n"))
	if err != nil {
		return nil, stats, fmt.Errorf("exclude: %w", err)
	}
	if !info.IsDir() { // a single file: no ignore rules, only the excludes and limits
		stats.IgnoreMode = IgnoreNone
		f, reason := check(abs, filepath.Base(abs), opts)
		if reason != "" {
			stats.Skip(reason)
			return nil, stats, nil
		}
		stats.Files, stats.Bytes = 1, f.Size
		return []File{f}, stats, nil
	}

	var files []File
	switch {
	case opts.NoGitIgnore:
		stats.IgnoreMode = IgnoreNone
		files, err = walkTree(ctx, abs, opts, excludes, false, &stats)
	case !opts.NoGit:
		if _, ok := gitcmd.WorkTreeRoot(ctx, abs); ok {
			stats.IgnoreMode = IgnoreGit
			files, err = walkGit(ctx, abs, opts, excludes, &stats)
			break
		}
		fallthrough
	default:
		stats.IgnoreMode = IgnoreFiles
		files, err = walkTree(ctx, abs, opts, excludes, true, &stats)
	}
	if err != nil {
		return nil, stats, err
	}
	slices.SortFunc(files, func(a, b File) int { return strings.Compare(a.Path, b.Path) })
	for _, f := range files {
		stats.Files++
		stats.Bytes += f.Size
	}
	return files, stats, nil
}

// walkTree walks the directory itself, applying .gitignore files with the
// package's own matcher when useIgnoreFiles is set.
func walkTree(ctx context.Context, root string, opts Options, excludes ignore.List,
	useIgnoreFiles bool, stats *Stats) ([]File, error) {
	var files []File
	var m ignore.Matcher // the .gitignore files of the directories being walked
	type frame struct {
		dir string
		pop func()
	}
	var stack []frame
	leave := func(rel string) {
		for len(stack) > 0 && !inside(rel, stack[len(stack)-1].dir) {
			stack[len(stack)-1].pop()
			stack = stack[:len(stack)-1]
		}
	}
	enter := func(dir string) {
		if !useIgnoreFiles {
			return
		}
		l, ok, err := ignore.ReadFile(root, dir)
		if err != nil {
			stats.Warnings = append(stats.Warnings, err.Error())
		}
		if ok {
			stack = append(stack, frame{dir, m.Push(l)})
		}
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			stats.Skip(SkipError)
			stats.Warnings = append(stats.Warnings, err.Error())
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if rel == "." {
			enter("")
			return nil
		}
		leave(rel)
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			if excluded(excludes, rel, true) {
				stats.Skip(SkipExcluded)
				return filepath.SkipDir
			}
			if m.Ignored(rel, true) {
				stats.Skip(SkipIgnored)
				return filepath.SkipDir
			}
			enter(rel)
			return nil
		}
		if excluded(excludes, rel, false) {
			stats.Skip(SkipExcluded)
			return nil
		}
		if m.Ignored(rel, false) {
			stats.Skip(SkipIgnored)
			return nil
		}
		f, reason := check(p, rel, opts)
		if reason != "" {
			stats.Skip(reason)
			return nil
		}
		files = append(files, f)
		return nil
	})
	return files, err
}

// walkGit asks git which files it considers part of the work tree: tracked
// files plus untracked ones that are not ignored, with git's own rules
// (nested .gitignore files, .git/info/exclude, the user's global excludes).
func walkGit(ctx context.Context, root string, opts Options, excludes ignore.List,
	stats *Stats) ([]File, error) {
	out, err := gitcmd.Output(ctx, root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	if err != nil {
		return nil, err
	}
	var m ignore.Matcher
	m.Push(excludes)
	var files []File
	seen := map[string]bool{}
	for _, rel := range strings.Split(string(out), "\x00") {
		if rel == "" || seen[rel] { // a file in conflict is listed once per stage
			continue
		}
		seen[rel] = true
		if excludedPath(&m, rel) {
			stats.Skip(SkipExcluded)
			continue
		}
		f, reason := check(filepath.Join(root, filepath.FromSlash(rel)), rel, opts)
		if reason != "" {
			stats.Skip(reason)
			continue
		}
		files = append(files, f)
	}
	return files, nil
}

// excludedPath checks a file and each of its parent directories against the
// excludes, since git lists files, not the directories a walk would skip.
func excludedPath(m *ignore.Matcher, rel string) bool {
	parts := strings.Split(rel, "/")
	for i := 1; i < len(parts); i++ {
		if m.Ignored(strings.Join(parts[:i], "/"), true) {
			return true
		}
	}
	return m.Ignored(rel, false)
}

func excluded(l ignore.List, rel string, isDir bool) bool {
	ex := false
	for _, p := range l.Patterns {
		if p.Match(rel, isDir) {
			ex = !p.Negate
		}
	}
	return ex
}

// check applies the per-file rules: no symlinks or special files, size limit.
func check(abs, rel string, opts Options) (File, string) {
	info, err := os.Lstat(abs)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return File{}, SkipMissing
	case err != nil:
		return File{}, SkipError
	case info.Mode()&fs.ModeSymlink != 0:
		return File{}, SkipSymlink
	case info.IsDir(): // a submodule listed by git
		return File{}, SkipSpecial
	case !info.Mode().IsRegular():
		return File{}, SkipSpecial
	case info.Size() > opts.MaxFileSize:
		return File{}, SkipTooLarge
	}
	return File{Path: rel, Abs: abs, Size: info.Size()}, ""
}

func inside(rel, dir string) bool {
	return dir == "" || rel == dir || strings.HasPrefix(rel, dir+"/")
}

// Read returns a file's text. It returns a skip reason instead for binary
// files. UTF-16 with a byte-order mark is decoded, and a UTF-8 BOM dropped.
func Read(f File) (text string, skip string, err error) {
	data, err := os.ReadFile(f.Abs)
	if err != nil {
		return "", SkipError, err
	}
	return Decode(data)
}

// Decode turns file contents into text, or reports them as binary.
func Decode(data []byte) (text string, skip string, err error) {
	switch {
	case bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}):
		data = data[3:]
	case bytes.HasPrefix(data, []byte{0xFF, 0xFE}):
		return utf16Text(data[2:], false), "", nil
	case bytes.HasPrefix(data, []byte{0xFE, 0xFF}):
		return utf16Text(data[2:], true), "", nil
	}
	if bytes.IndexByte(data[:min(len(data), binarySniff)], 0) >= 0 {
		return "", SkipBinary, nil
	}
	if !utf8.Valid(data) {
		// Latin-1 and other legacy encodings: keep the ASCII parts matchable,
		// which is where credentials are, and do not fail the file.
		return strings.ToValidUTF8(string(data), "�"), "", nil
	}
	return string(data), "", nil
}

func utf16Text(b []byte, bigEndian bool) string {
	units := make([]uint16, len(b)/2)
	for i := range units {
		if bigEndian {
			units[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			units[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	return string(utf16.Decode(units))
}
