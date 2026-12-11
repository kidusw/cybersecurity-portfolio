// Package mask hides secrets before they reach any output.
//
// It is the only code that handles a full secret after matching: findings
// carry the masked form only, so no reporter can print what it never
// receives (docs/design.md, Masking).
package mask

import (
	"strings"
	"unicode/utf8"
)

// Stars replaces the hidden part of every secret. Its length is fixed so it
// says nothing about the secret's length.
const Stars = "****"

// MaxShown is the most leading characters ever shown.
const MaxShown = 4

// MinLenToShow is the shortest secret that keeps any characters: shorter
// values are all stars, because a few characters of a short password are a
// large part of it.
const MinLenToShow = 8

// Shown returns how many leading characters of an n-character secret are
// kept: at most MaxShown and never more than a quarter of the secret.
func Shown(n int) int {
	if n < MinLenToShow {
		return 0
	}
	return min(MaxShown, n/4)
}

// Secret returns s with all but its first Shown(len) characters replaced by
// Stars. Characters are counted as runes, so a multi-byte character is never
// cut in half. Invalid UTF-8 is treated byte by byte as U+FFFD.
func Secret(s string) string {
	n := utf8.RuneCountInString(s)
	keep := Shown(n)
	var b strings.Builder
	b.Grow(keep*utf8.UTFMax + len(Stars))
	for i, r := range []rune(s) {
		if i == keep {
			break
		}
		if r < 0x20 || r == 0x7f {
			r = '?' // never echo control characters (terminal escapes) from a secret
		}
		b.WriteRune(r)
	}
	b.WriteString(Stars)
	return b.String()
}

// Line returns line with every occurrence of secret replaced by its masked
// form, for showing a finding in context. An empty secret leaves the line
// unchanged.
func Line(line, secret string) string {
	if secret == "" {
		return line
	}
	return strings.ReplaceAll(line, secret, Secret(secret))
}
