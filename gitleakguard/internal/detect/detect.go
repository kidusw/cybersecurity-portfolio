// Package detect runs rules over text and turns matches into findings.
//
// The full secret exists here only between matching and masking: Finding
// carries the masked form, its entropy and a fingerprint, never the value.
package detect

import (
	"crypto/sha256"
	"encoding/hex"
	"math"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/allow"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/filter"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/mask"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// Detector applies a compiled rule set. It is safe for concurrent use.
type Detector struct {
	rules     []*rules.Rule
	allow     *allow.List
	noFilters bool
}

// New returns a detector for the given compiled rules.
func New(rs []*rules.Rule) *Detector { return &Detector{rules: rs} }

// WithAllowlist returns a detector that marks findings the list allows
// (Finding.AllowedBy) instead of dropping them, so they can be counted.
func (d *Detector) WithAllowlist(l *allow.List) *Detector {
	return &Detector{rules: d.rules, allow: l, noFilters: d.noFilters}
}

// WithoutFilters returns a detector that reports candidates the
// false-positive filters would drop (for audits). Inline allow comments
// and the allowlist still apply.
func (d *Detector) WithoutFilters() *Detector {
	return &Detector{rules: d.rules, allow: d.allow, noFilters: true}
}

// Rules returns the detector's rules.
func (d *Detector) Rules() []*rules.Rule { return d.rules }

type candidate struct {
	rule                 *rules.Rule
	start, end           int // byte offsets of the secret in the text
	matchStart, matchEnd int // byte offsets of the whole match
	secret, name         string
}

// Scan returns the findings in text, which came from path (relative, with
// forward slashes), sorted by position.
func (d *Detector) Scan(path, text string) []models.Finding { return d.ScanAt(path, text, 1) }

// ScanAt is Scan for text whose first line is line firstLine of the file,
// such as a run of lines a commit added.
func (d *Detector) ScanAt(path, text string, firstLine int) []models.Finding {
	lower := asciiLower(text)
	lines := lineStarts(text)
	var cands []candidate
	add := func(r *rules.Rule, chunk string, offset int) {
		for _, m := range r.Regexp().FindAllStringSubmatchIndex(chunk, -1) {
			if start, end, ok := r.SecretSpan(m); ok {
				c := candidate{rule: r, start: offset + start, end: offset + end,
					matchStart: offset + m[0], matchEnd: offset + m[1], secret: chunk[start:end]}
				if ns, ne, ok := r.NameSpan(m); ok {
					c.name = chunk[ns:ne]
				}
				cands = append(cands, c)
			}
		}
	}
	for _, r := range d.rules {
		if r.MultiLine {
			if containsAny(lower, r.Keywords) {
				add(r, text, 0)
			}
			continue
		}
		for _, i := range keywordLines(lower, lines, r.Keywords) {
			start, end := lines[i], len(text)
			if i+1 < len(lines) {
				end = lines[i+1] - 1 // without the newline
			}
			add(r, text[start:end], start)
		}
	}
	cands = dropShadowed(cands)
	if len(cands) == 0 {
		return nil
	}
	findings := make([]models.Finding, 0, len(cands))
	for _, c := range cands {
		loc := models.Location{Path: path}
		loc.StartLine, loc.StartColumn = position(text, lines, c.start)
		loc.EndLine, loc.EndColumn = position(text, lines, c.end)
		loc.StartLine += firstLine - 1
		loc.EndLine += firstLine - 1
		fp := Fingerprint(c.rule, path, loc.StartLine, c.secret)
		var reason, filtered string
		switch {
		case filter.HasInlineAllow(matchLines(text, lines, c.matchStart, c.matchEnd)):
			reason = "inline " + filter.InlineAllow + " comment"
		case !d.noFilters:
			filtered, _ = filter.Check(filter.Candidate{Rule: c.rule, Secret: c.secret, Name: c.name})
		}
		if reason == "" && filtered == "" {
			reason, _ = d.allow.Match(c.rule.ID, path, c.secret, fp)
		}
		findings = append(findings, models.Finding{
			RuleID:      c.rule.ID,
			Description: c.rule.Description,
			Severity:    c.rule.Severity,
			Masked:      mask.Secret(c.secret),
			Fingerprint: fp,
			Location:    loc,
			Entropy:     math.Round(filter.Entropy(c.secret)*1000) / 1000,
			AllowedBy:   reason,
			FilteredBy:  filtered,
			Key:         dedupKey(c.rule.ID, path, c.secret),
		})
	}
	SortFindings(findings)
	return findings
}

// dropShadowed removes a generic rule's candidate when a format rule found a
// secret overlapping it (`GITHUB_TOKEN = "ghp_..."` is a GitHub token, not
// also a generic secret), and exact duplicates.
func dropShadowed(cands []candidate) []candidate {
	out := make([]candidate, 0, len(cands)) // not cands[:0]: the inner loop reads every candidate
	for i, c := range cands {
		shadowed := false
		for j, o := range cands {
			if i == j || c.start >= o.end || o.start >= c.end {
				continue
			}
			if c.rule.Generic && !o.rule.Generic {
				shadowed = true
				break
			}
			if c.rule.Generic == o.rule.Generic && j < i && c.start == o.start && c.end == o.end {
				shadowed = true // two rules of the same kind on the same span: keep the first
				break
			}
		}
		if !shadowed {
			out = append(out, c)
		}
	}
	return out
}

// SortFindings orders findings by path, line, column, then rule ID.
func SortFindings(fs []models.Finding) {
	slices.SortStableFunc(fs, func(a, b models.Finding) int {
		if c := strings.Compare(a.Location.Path, b.Location.Path); c != 0 {
			return c
		}
		if a.Location.StartLine != b.Location.StartLine {
			return a.Location.StartLine - b.Location.StartLine
		}
		if a.Location.StartColumn != b.Location.StartColumn {
			return a.Location.StartColumn - b.Location.StartColumn
		}
		return strings.Compare(a.RuleID, b.RuleID)
	})
}

// Fingerprint is a stable ID for a finding (docs/design.md, Fingerprints).
// Format rules hash the secret, so the ID survives line moves; generic rules
// use the line, because the hash of a weak password could be confirmed by
// guessing.
func Fingerprint(r *rules.Rule, path string, line int, secret string) string {
	if r.Generic {
		return r.ID + ":" + path + ":" + strconv.Itoa(line)
	}
	sum := sha256.Sum256([]byte(secret))
	return r.ID + ":" + path + ":" + hex.EncodeToString(sum[:8])
}

// dedupKey identifies one secret in one file across commits. It holds a
// hash of the full secret, so it stays in memory (Finding.Key is never
// serialised).
func dedupKey(ruleID, path, secret string) string {
	sum := sha256.Sum256([]byte(secret))
	return ruleID + "\x00" + path + "\x00" + hex.EncodeToString(sum[:])
}

// matchLines returns the full lines a match spans.
func matchLines(text string, starts []int, from, to int) string {
	first := starts[lineOf(starts, from)]
	last := len(text)
	if i := lineOf(starts, max(to-1, from)) + 1; i < len(starts) {
		last = starts[i]
	}
	return text[first:last]
}

// asciiLower lowercases ASCII letters only, so byte offsets are unchanged.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

// keywordLines returns, in order and without repeats, the indexes of the
// lines (as given by lineStarts) that contain any of the keywords.
func keywordLines(lower string, starts []int, keywords []string) []int {
	var hits []int
	for _, k := range keywords {
		for off := 0; ; {
			i := strings.Index(lower[off:], k)
			if i < 0 {
				break
			}
			line := lineOf(starts, off+i)
			hits = append(hits, line)
			// Skip to the next line: one hit per line is enough.
			if line+1 >= len(starts) {
				break
			}
			off = starts[line+1]
		}
	}
	slices.Sort(hits)
	return slices.Compact(hits)
}

func lineOf(starts []int, off int) int {
	i, found := slices.BinarySearch(starts, off)
	if !found {
		i--
	}
	return i
}

// lineStarts returns the byte offset at which each line begins.
func lineStarts(text string) []int {
	starts := []int{0}
	for i := range len(text) {
		if text[i] == '\n' {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// position converts a byte offset to a 1-based line and a 1-based column
// counted in runes. For an end offset this is the column after the last
// character, as SARIF's endColumn is.
func position(text string, starts []int, off int) (line, col int) {
	i := lineOf(starts, off)
	return i + 1, utf8.RuneCountInString(text[starts[i]:off]) + 1
}
