// Package report renders scan results: text for people, JSON for scripts
// and SARIF 2.1.0 for code-scanning services such as GitHub's. Every format
// carries masked secrets only; the full value never reaches this package.
package report

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/scan"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// Formats lists the output formats, the default first.
var Formats = []string{"text", "json", "sarif"}

// Meta is what a report says about the run besides its results.
type Meta struct {
	Version string // the tool's version
	Config  string // the settings file used, if any
}

// New builds the report model of a scan.
func New(res scan.Result, meta Meta) models.Report {
	mode := "files"
	switch res.Stats.IgnoreMode {
	case source.IgnoreHistory:
		mode = "history"
	case source.IgnoreStaged:
		mode = "staged"
	}
	sum := models.Summary{
		Findings:   len(res.Findings),
		BySeverity: map[models.Severity]int{},
		Files:      res.Stats.Files,
		Commits:    res.Stats.Commits,
		Bytes:      res.Stats.Bytes,
		Skipped:    map[string]int{},
		Warnings:   append([]string{}, res.Stats.Warnings...),
		DurationMS: res.Duration.Milliseconds(),
	}
	if mode == "files" {
		sum.IgnoreMode = res.Stats.IgnoreMode
	}
	for _, s := range models.Severities {
		sum.BySeverity[s] = 0
	}
	for _, f := range res.Findings {
		sum.BySeverity[f.Severity]++
	}
	for _, a := range res.Allowed {
		if a.FilteredBy != "" {
			sum.Filtered++
		} else {
			sum.Allowed++
		}
	}
	for reason, n := range res.Stats.Skipped {
		sum.Skipped[reason] = n
	}
	return models.Report{
		SchemaVersion: models.ReportSchemaVersion,
		Tool:          models.Tool{Name: "gitleakguard", Version: meta.Version},
		Mode:          mode,
		Root:          res.Root,
		Config:        meta.Config,
		Findings:      nonNil(res.Findings),
		Allowed:       nonNil(res.Allowed),
		Summary:       sum,
	}
}

func nonNil(fs []models.Finding) []models.Finding {
	if fs == nil {
		return []models.Finding{}
	}
	return fs
}

// Text writes one line per finding: location, severity, rule, masked
// secret, the commit for history findings, and for an allowed or filtered
// match the reason. Allowed matches are written only if withAllowed.
func Text(w io.Writer, rep models.Report, withAllowed bool) error {
	fs := rep.Findings
	if withAllowed {
		fs = append(slices.Clone(fs), rep.Allowed...)
	}
	for _, f := range fs {
		note := ""
		switch {
		case f.AllowedBy != "":
			note = "  allowed: " + Printable(f.AllowedBy)
		case f.FilteredBy != "":
			note = "  filtered: " + Printable(f.FilteredBy)
		}
		commit := ""
		if f.Commit != nil {
			commit = fmt.Sprintf("  commit %.12s %s", f.Commit.SHA, f.Commit.Date.Format("2006-01-02"))
			if f.Commits > 1 {
				commit += fmt.Sprintf(" (+%d later)", f.Commits-1)
			}
		}
		if _, err := fmt.Fprintf(w, "%s:%d:%d  %-8s  %-24s  %s%s%s\n", Printable(f.Location.Path),
			f.Location.StartLine, f.Location.StartColumn, f.Severity, f.RuleID, f.Masked, commit, note); err != nil {
			return err
		}
	}
	return nil
}

// Summary writes the human summary: counts, what was scanned, skips and
// warnings.
func Summary(w io.Writer, rep models.Report) {
	s := rep.Summary
	var parts []string
	for _, sev := range models.Severities {
		if n := s.BySeverity[sev]; n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, sev))
		}
	}
	found := plural(s.Findings, "finding")
	if len(parts) > 0 {
		found += " (" + strings.Join(parts, ", ") + ")"
	}
	extra := ""
	if s.Allowed > 0 {
		extra += fmt.Sprintf("; %d allowed", s.Allowed)
	}
	if s.Filtered > 0 {
		extra += fmt.Sprintf("; %d filtered as not secrets", s.Filtered)
	}
	dur := fmt.Sprintf("%dms", s.DurationMS)
	switch rep.Mode {
	case "staged":
		_, _ = fmt.Fprintf(w, "%s in %s (%s added), %s%s\n", found, plural(s.Files, "staged file"),
			humanBytes(s.Bytes), dur, extra)
	case "history":
		_, _ = fmt.Fprintf(w, "%s in %s (%s, %s added), %s%s\n", found, plural(s.Commits, "commit"),
			plural(s.Files, "file change"), humanBytes(s.Bytes), dur, extra)
	default:
		_, _ = fmt.Fprintf(w, "%s in %s (%s), %s, ignore rules: %s%s\n", found, plural(s.Files, "file"),
			humanBytes(s.Bytes), dur, s.IgnoreMode, extra)
	}
	var skipped []string
	for _, reason := range skipOrder(s.Skipped) {
		skipped = append(skipped, fmt.Sprintf("%d %s", s.Skipped[reason], reason))
	}
	if len(skipped) > 0 {
		_, _ = fmt.Fprintf(w, "skipped: %s\n", strings.Join(skipped, ", "))
	}
	for _, warn := range s.Warnings {
		_, _ = fmt.Fprintln(w, "warning:", Printable(warn))
	}
}

// skipOrder lists the skip reasons present, the known ones in a fixed
// order and any others after them alphabetically.
func skipOrder(skipped map[string]int) []string {
	known := []string{source.SkipIgnored, source.SkipExcluded, source.SkipBinary, source.SkipTooLarge,
		source.SkipSymlink, source.SkipSpecial, source.SkipMissing, source.SkipError}
	var out, other []string
	for _, r := range known {
		if skipped[r] > 0 {
			out = append(out, r)
		}
	}
	for r, n := range skipped {
		if n > 0 && !slices.Contains(known, r) {
			other = append(other, r)
		}
	}
	slices.SortFunc(other, cmp.Compare)
	return append(out, other...)
}

// Printable replaces control characters, so a hostile file name cannot
// send escape sequences to the terminal, and bidirectional formatting
// characters, so it cannot display as a different name (U+202E reverses the
// text after it).
func Printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) {
			return '?'
		}
		return r
	}, s)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return fmt.Sprintf("%d %ss", n, word)
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return plural(int(n), "byte")
}
