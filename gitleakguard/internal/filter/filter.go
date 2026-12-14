// Package filter drops candidates that match a rule but are not secrets:
// placeholders, low-entropy values, and names or code where a generic rule
// expected a value (docs/design.md, False-positive filtering).
//
// Every filter returns a reason, which is recorded on the finding
// (Finding.FilteredBy) so suppressed candidates can be counted and listed
// with --report-allowed. Reasons never quote the secret.
package filter

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
)

// InlineAllow is the marker that allows every finding on its line.
const InlineAllow = "gitleakguard:allow"

// Candidate is a rule match being judged.
type Candidate struct {
	Rule   *rules.Rule
	Secret string
	Name   string // the name the secret is assigned to, if the rule captures it
}

// Filter judges a candidate; it returns a reason when the candidate is not
// a secret.
type Filter struct {
	Name  string
	Check func(Candidate) (reason string, drop bool)
}

// All lists the filters in the order they are tried.
var All = []Filter{
	{"placeholder", Placeholder},
	{"entropy", LowEntropy},
	{"identifier", Identifier},
}

// Check runs the filters; it returns "name: reason" for the first that drops
// the candidate.
func Check(c Candidate) (string, bool) {
	for _, f := range All {
		if reason, drop := f.Check(c); drop {
			return f.Name + ": " + reason, true
		}
	}
	return "", false
}

// HasInlineAllow reports whether text (the lines of a match) carries the
// inline allow marker.
func HasInlineAllow(text string) bool { return strings.Contains(text, InlineAllow) }

// Placeholder drops documentation values, templates and dummy values.
//
// For every rule: the word "example" (AWS's published sample keys end in
// EXAMPLE), complete templates (<...>, ${...}, {{ }}, %(...)s), and one
// character making up half the value (ghp_xxxx..., ********). Format rules
// stop there: their values are long random strings, and a short word list
// would drop a real token now and then by chance. Generic rules also drop
// placeholder words (changeme, your_..., dummy) and whole-value dummies
// (password, 12345678).
func Placeholder(c Candidate) (string, bool) {
	s := c.Secret
	lower := strings.ToLower(s)
	if strings.Contains(lower, "example") {
		return `contains "example"`, true
	}
	if kind := templateKind(strings.Trim(s, `"'`)); kind != "" {
		return "a template " + kind, true
	}
	if ch, share := mostCommon(s); utf8.RuneCountInString(s) >= 8 && share >= 0.5 {
		return fmt.Sprintf("one character (%s) is %.0f%% of it", describe(ch), share*100), true
	}
	if !c.Rule.Generic {
		return "", false
	}
	for _, w := range placeholderWords {
		if containsWord(s, w) {
			return fmt.Sprintf("contains %q", w), true
		}
	}
	norm := strings.Trim(lower, `"',;`)
	for _, d := range dummyValues {
		if norm == d {
			return "a common dummy value", true
		}
	}
	if isSequence(norm) {
		return "a keyboard or counting sequence", true
	}
	return "", false
}

var placeholderWords = []string{
	"changeme", "change_me", "change-me", "changeit", "placeholder", "dummy", "redacted",
	"your_", "your-", "yourpassword", "yourtoken", "yoursecret", "yourkey",
	"_here", "-here", "insert", "replace_me", "replaceme", "sample", "notreal", "not_real",
}

var dummyValues = []string{
	"password", "passw0rd", "p@ssw0rd", "secret", "admin", "root", "pass", "pwd", "token", "apikey",
	"test", "testing", "testtest", "default", "none", "null", "empty", "foobar", "foo", "bar",
	"letmein", "qwerty", "qwertyuiop", "12345678", "123456789", "1234567890", "abcdefgh",
}

// containsWord reports whether s contains the placeholder word w as a word,
// ignoring case. It must start a word (at the beginning of s, after a
// non-letter, or at a lowercase-to-uppercase step as in myChangeMe) and be
// written as a word is: all lowercase, all uppercase, or capitalized with at
// most two capitals (ChangeMe, Change_Me). A random token spells a word now
// and then (c5PdummY1O, found by the property test), but rarely like that.
func containsWord(s, w string) bool {
	lower := strings.ToLower(s)
	for i := 0; ; {
		j := strings.Index(lower[i:], w)
		if j < 0 {
			return false
		}
		at := i + j
		if startsWord(s, at) && wordCase(s[at:at+len(w)]) {
			return true
		}
		i = at + 1
	}
}

func startsWord(s string, at int) bool {
	return at == 0 || !isLetter(s[at-1]) || isLower(s[at-1]) && isUpper(s[at])
}

func wordCase(word string) bool {
	letters, upper := 0, 0
	for i := range len(word) {
		if isLetter(word[i]) {
			letters++
			if isUpper(word[i]) {
				upper++
			}
		}
	}
	return upper == 0 || upper == letters || isUpper(word[0]) && upper <= 2
}

func isLetter(b byte) bool { return isLower(b) || isUpper(b) }
func isLower(b byte) bool  { return b >= 'a' && b <= 'z' }
func isUpper(b byte) bool  { return b >= 'A' && b <= 'Z' }

// isSequence reports whether s is a run of consecutive characters
// (abcdefgh, 12345678, 87654321) or a keyboard row.
func isSequence(s string) bool {
	if len(s) < 6 {
		return false
	}
	for _, row := range []string{"qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321"} {
		if strings.Contains(row, s) {
			return true
		}
	}
	up, down := true, true
	for i := 1; i < len(s); i++ {
		up = up && s[i] == s[i-1]+1
		down = down && s[i] == s[i-1]-1
	}
	return up || down
}

// LowEntropy drops values whose Shannon entropy is below the rule's minimum:
// repeated patterns rather than random or chosen secrets.
func LowEntropy(c Candidate) (string, bool) {
	if c.Rule.MinEntropy <= 0 {
		return "", false
	}
	if h := Entropy(c.Secret); h < c.Rule.MinEntropy {
		return fmt.Sprintf("%.2f bits per character, under %.2f", h, c.Rule.MinEntropy), true
	}
	return "", false
}

// Identifier drops, for generic rules only, values that are names or code
// rather than secrets: the variable's own name (credential=credential,
// AWSSecretAccessKey = "aws-secret-access-key") and fragments of a string
// concatenation. A value made of words is kept: my-super-secret-key is a
// weak secret, not a name.
func Identifier(c Candidate) (string, bool) {
	if !c.Rule.Generic {
		return "", false
	}
	s := strings.Trim(c.Secret, `"',;`)
	if c.Name != "" && normalize(s) == normalize(c.Name) {
		return "the value is the variable's own name", true
	}
	if codeFragment.MatchString(s) {
		return "a fragment of code, not a value", true
	}
	return "", false
}

// templates are placeholder constructs that make up the whole value.
// Template characters inside a value are not enough: random passwords
// contain <, >, $, { and %, and the property test found such values.
var templates = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"<...>", regexp.MustCompile(`^<[A-Za-z][A-Za-z0-9 _.-]+>$`)},
	{"${...}", regexp.MustCompile(`^\$\{[A-Za-z_][A-Za-z0-9_.:-]*\}$`)},
	{"{{ ... }}", regexp.MustCompile(`^\{\{.*\}\}$`)},
	{"%(...)s", regexp.MustCompile(`^%\([A-Za-z_][A-Za-z0-9_]*\)s$`)},
}

func templateKind(s string) string {
	for _, t := range templates {
		if t.re.MatchString(s) {
			return t.kind
		}
	}
	return ""
}

// codeFragment is what a generic rule captures from a string concatenation
// such as `"TOKEN="+token+"\n"` or `"password = "+getPassword("`: the
// closing and opening quotes look like a quoted value, `+token+`. The whole
// value must have that shape, and the name must start in lowercase and
// hold no digits. Less is not enough: one base64 secret in 64 starts with
// +, and random values of this shape turn up (the property test found
// them); a random 16-character value without a digit is rare.
var codeFragment = regexp.MustCompile(`^\+[a-z_][A-Za-z_.]{1,60}[+(]$`)

// normalize lowercases s and drops everything but letters and digits, so
// DB_PASSWORD, dbPassword and db-password compare equal.
func normalize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Entropy is the Shannon entropy of s in bits per character.
func Entropy(s string) float64 {
	n := utf8.RuneCountInString(s)
	if n == 0 {
		return 0
	}
	counts := map[rune]int{}
	for _, r := range s {
		counts[r]++
	}
	h := 0.0
	for _, c := range counts {
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

// mostCommon returns the most frequent rune and its share of s.
func mostCommon(s string) (rune, float64) {
	counts := map[rune]int{}
	best, most, n := rune(0), 0, 0
	for _, r := range s {
		n++
		counts[r]++
		if counts[r] > most || (counts[r] == most && r < best) {
			best, most = r, counts[r]
		}
	}
	if n == 0 {
		return 0, 0
	}
	return best, float64(most) / float64(n)
}

// describe names a placeholder character for a reason; only characters
// typical of placeholders are spelled out.
func describe(r rune) string {
	if strings.ContainsRune("xX*#.0-_", r) {
		return fmt.Sprintf("%q", r)
	}
	return "a repeated character"
}
