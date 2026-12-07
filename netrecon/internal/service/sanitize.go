package service

import "strings"

// MaxBanner is the longest banner kept in a report, in bytes.
const MaxBanner = 256

// Sanitize makes bytes from a scanned host safe to print and store: every
// byte outside printable ASCII (control characters, escape sequences,
// non-ASCII) becomes a space, runs of spaces collapse to one, and the result
// is trimmed and cut to MaxBanner bytes with "..." appended when cut.
// Reports and terminals therefore never see raw bytes chosen by the target.
func Sanitize(data []byte) string {
	var b strings.Builder
	space := false
	for _, c := range data {
		if c <= ' ' || c > '~' {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteByte(c)
	}
	if out := b.String(); len(out) > MaxBanner {
		return strings.TrimRight(out[:MaxBanner], " ") + "..."
	}
	return b.String()
}
