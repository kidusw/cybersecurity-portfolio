// Package models holds the types shared by sources, detection, filters and
// reporters. Findings carry masked secrets only (internal/mask).
package models

import (
	"fmt"
	"strings"
	"time"
)

// Severity says how bad an exposed credential is. Order matters: see Rank.
type Severity string

// Severities, most severe first.
const (
	Critical Severity = "critical"
	High     Severity = "high"
	Medium   Severity = "medium"
	Low      Severity = "low"
)

// Severities lists every severity, most severe first.
var Severities = []Severity{Critical, High, Medium, Low}

// Rank is 0 for critical up to 3 for low, for sorting most severe first.
// An unknown severity ranks after all known ones.
func (s Severity) Rank() int {
	for i, v := range Severities {
		if v == s {
			return i
		}
	}
	return len(Severities)
}

// ParseSeverity accepts any case, for flags and config files.
func ParseSeverity(s string) (Severity, error) {
	v := Severity(strings.ToLower(strings.TrimSpace(s)))
	if v.Rank() == len(Severities) {
		return "", fmt.Errorf("unknown severity %q (want critical, high, medium or low)", s)
	}
	return v, nil
}

// Location is where a finding's secret is: a path relative to the scan root,
// with forward slashes, and 1-based lines and columns. Columns count runes;
// EndColumn is the column just after the secret, as in SARIF.
type Location struct {
	Path        string `json:"path"`
	StartLine   int    `json:"start_line"`
	EndLine     int    `json:"end_line"`
	StartColumn int    `json:"start_column"`
	EndColumn   int    `json:"end_column"`
}

// Commit identifies the commit a history finding was introduced in.
type Commit struct {
	SHA     string    `json:"sha"`
	Author  string    `json:"author"`
	Email   string    `json:"email"`
	Date    time.Time `json:"date"`
	Message string    `json:"message"` // first line only
}

// Finding is one exposed credential. Masked is the only form of the secret
// it holds.
type Finding struct {
	RuleID      string   `json:"rule_id"`
	Description string   `json:"description"`
	Severity    Severity `json:"severity"`
	Masked      string   `json:"masked"`
	Fingerprint string   `json:"fingerprint"`
	Location    Location `json:"location"`
	Commit      *Commit  `json:"commit,omitempty"`
	Entropy     float64  `json:"entropy"`
	// AllowedBy is the reason an allowlist entry gave for waving the
	// finding through; empty for a finding that counts.
	AllowedBy string `json:"allowed_by,omitempty"`
	// FilteredBy names the false-positive filter that judged the match not
	// to be a secret, and why; empty for a finding that counts.
	FilteredBy string `json:"filtered_by,omitempty"`
	// Commits is, for a history finding, how many commits added this
	// secret to this file: the commit named in Commit, plus later re-adds.
	Commits int `json:"commits,omitempty"`
	// Key identifies the secret in this file for de-duplication across
	// commits. It contains a hash of the full secret, so it is never
	// serialised or printed.
	Key string `json:"-"`
}

// ReportSchemaVersion is the version of the JSON report format
// (docs/report.schema.json). It changes only when a field is removed or
// changes meaning; new fields keep the version.
const ReportSchemaVersion = 1

// Report is the JSON report: everything a scan found, with secrets masked.
type Report struct {
	SchemaVersion int    `json:"schema_version"`
	Tool          Tool   `json:"tool"`
	Mode          string `json:"mode"` // "files" or "history"
	Root          string `json:"root"`
	Config        string `json:"config,omitempty"` // the settings file used, if any
	// Findings are the credentials that count, most severe first.
	Findings []Finding `json:"findings"`
	// Allowed holds matches an allowlist entry or inline comment allowed
	// (AllowedBy set) or a filter judged not to be secrets (FilteredBy set).
	Allowed []Finding `json:"allowed"`
	Summary Summary   `json:"summary"`
}

// Tool names the program that wrote a report.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Summary counts what a scan covered and found.
type Summary struct {
	Findings   int              `json:"findings"`
	BySeverity map[Severity]int `json:"by_severity"`
	Allowed    int              `json:"allowed"`  // by the config or an inline comment
	Filtered   int              `json:"filtered"` // judged not to be secrets
	Files      int              `json:"files"`    // files scanned; for history, file changes
	Commits    int              `json:"commits,omitempty"`
	Bytes      int64            `json:"bytes"`
	Skipped    map[string]int   `json:"skipped"`
	IgnoreMode string           `json:"ignore_mode,omitempty"`
	Warnings   []string         `json:"warnings"`
	DurationMS int64            `json:"duration_ms"`
}
