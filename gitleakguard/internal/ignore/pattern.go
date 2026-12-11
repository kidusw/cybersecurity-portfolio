// Package ignore matches paths against gitignore-style patterns.
//
// It implements the rules of gitignore(5) that matter for deciding which
// files to scan: comments and blank lines, trailing-space trimming,
// backslash escapes, negation with "!", directory-only patterns ending in
// "/", anchoring (a "/" at the start or in the middle ties a pattern to the
// directory of its .gitignore; otherwise it matches a name at any depth),
// "*", "?", character classes and "**". Matching is case-sensitive; git on
// Windows and macOS defaults to case-insensitive (core.ignorecase), which
// is one reason the walker asks git itself inside a repository.
package ignore

import (
	"fmt"
	"regexp"
	"strings"
)

// Pattern is one compiled line of a .gitignore file or one exclude glob.
type Pattern struct {
	Source  string // the line as written, for messages
	Negate  bool   // "!pattern": re-include what an earlier pattern excluded
	DirOnly bool   // "pattern/": matches directories only
	re      *regexp.Regexp
}

// Compile turns one gitignore line into a Pattern. It returns ok=false for
// lines that are not patterns (blank lines and comments).
func Compile(line string) (p Pattern, ok bool, err error) {
	p.Source = line
	line = strings.TrimSuffix(line, "\r")
	line = trimTrailingSpaces(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return Pattern{}, false, nil
	}
	switch {
	case strings.HasPrefix(line, "!"):
		p.Negate = true
		line = line[1:]
	case strings.HasPrefix(line, `\!`), strings.HasPrefix(line, `\#`):
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		p.DirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	if line == "" {
		return Pattern{}, false, nil
	}
	anchored := strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	expr, err := translate(line)
	if err != nil {
		return Pattern{}, false, fmt.Errorf("pattern %q: %w", p.Source, err)
	}
	if !anchored {
		expr = "(?:.*/)?" + expr // a bare name matches at any depth
	}
	p.re, err = regexp.Compile("^" + expr + "$")
	if err != nil {
		return Pattern{}, false, fmt.Errorf("pattern %q: %w", p.Source, err)
	}
	return p, true, nil
}

// Match reports whether the pattern matches path, a slash-separated path
// relative to the directory the pattern belongs to.
func (p Pattern) Match(path string, isDir bool) bool {
	if p.DirOnly && !isDir {
		return false
	}
	return p.re.MatchString(path)
}

// trimTrailingSpaces drops trailing spaces unless the last one is escaped.
func trimTrailingSpaces(s string) string {
	for strings.HasSuffix(s, " ") && !strings.HasSuffix(s, `\ `) {
		s = s[:len(s)-1]
	}
	return s
}

// translate converts a gitignore glob into a regular expression body.
func translate(glob string) (string, error) {
	var b strings.Builder
	for i := 0; i < len(glob); i++ {
		c := glob[i]
		switch {
		case strings.HasPrefix(glob[i:], "**/") && (i == 0 || glob[i-1] == '/'):
			b.WriteString("(?:.*/)?") // leading or middle "**/": zero or more directories
			i += 2
		case strings.HasPrefix(glob[i:], "/**") && i+3 == len(glob):
			b.WriteString("/.*") // trailing "/**": everything inside
			i += 2
		case strings.HasPrefix(glob[i:], "**") && (i == 0 || glob[i-1] == '/') && i+2 == len(glob):
			b.WriteString(".*")
			i++
		case c == '*':
			b.WriteString("[^/]*")
		case c == '?':
			b.WriteString("[^/]")
		case c == '[':
			end, class, err := charClass(glob, i)
			if err != nil {
				return "", err
			}
			b.WriteString(class)
			i = end
		case c == '\\' && i+1 < len(glob):
			i++
			b.WriteString(regexp.QuoteMeta(string(glob[i])))
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	return b.String(), nil
}

// charClass translates "[...]" starting at glob[start]; it returns the index
// of the closing bracket.
func charClass(glob string, start int) (end int, class string, err error) {
	i := start + 1
	var b strings.Builder
	b.WriteString("[")
	if i < len(glob) && (glob[i] == '!' || glob[i] == '^') {
		b.WriteString("^/")
		i++
	}
	first := true
	for ; i < len(glob); i++ {
		c := glob[i]
		if c == ']' && !first {
			b.WriteString("]")
			return i, b.String(), nil
		}
		first = false
		switch c {
		case '\\', '[', ']', '^':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return 0, "", fmt.Errorf("unterminated character class")
}
