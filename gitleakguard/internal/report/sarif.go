package report

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// SARIF 2.1.0 (OASIS standard). Only the properties GitLeakGuard fills are
// declared; docs/design.md lists how each finding field maps.
const (
	sarifVersion = "2.1.0"
	sarifSchema  = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	// FingerprintKey names GitLeakGuard's fingerprint in partialFingerprints.
	// Code-scanning services match alerts across runs by it, so it changes
	// only if fingerprints change meaning.
	FingerprintKey = "gitleakguard/v1"
	infoURI        = "https://github.com/kidusw/cybersecurity-portfolio/tree/main/gitleakguard"
	rulesDocURI    = infoURI + "/docs/rules.md"
)

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool        sarifTool         `json:"tool"`
	Invocations []sarifInvocation `json:"invocations"`
	Results     []sarifResult     `json:"results"`
	ColumnKind  string            `json:"columnKind"`
	Properties  map[string]any    `json:"properties,omitempty"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name            string      `json:"name"`
	Version         string      `json:"version"`
	SemanticVersion string      `json:"semanticVersion,omitempty"`
	InformationURI  string      `json:"informationUri"`
	Rules           []sarifRule `json:"rules"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	FullDescription      sarifText      `json:"fullDescription"`
	Help                 sarifText      `json:"help"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifInvocation struct {
	ExecutionSuccessful        bool                `json:"executionSuccessful"`
	ToolExecutionNotifications []sarifNotification `json:"toolExecutionNotifications,omitempty"`
}

type sarifNotification struct {
	Level   string    `json:"level"`
	Message sarifText `json:"message"`
}

type sarifResult struct {
	RuleID              string             `json:"ruleId"`
	RuleIndex           int                `json:"ruleIndex"`
	Level               string             `json:"level"`
	Message             sarifText          `json:"message"`
	Locations           []sarifLocation    `json:"locations"`
	PartialFingerprints map[string]string  `json:"partialFingerprints"`
	Suppressions        []sarifSuppression `json:"suppressions,omitempty"`
	Properties          map[string]any     `json:"properties,omitempty"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

type sarifSuppression struct {
	Kind          string `json:"kind"`
	Status        string `json:"status"`
	Justification string `json:"justification"`
}

// SARIFOptions control a SARIF log.
type SARIFOptions struct {
	// WithAllowed includes allowed and filtered matches, as suppressed
	// results.
	WithAllowed bool
	// URIPrefix is put before every path: the scan root's path in its
	// repository (dir/ for a scan of dir inside a work tree), so locations
	// are relative to the repository root, as code-scanning services read
	// them.
	URIPrefix string
}

// SARIF writes the report as a SARIF 2.1.0 log with one run. ruleSet is
// the rules that ran, listed in tool.driver.rules in that order.
func SARIF(w io.Writer, rep models.Report, ruleSet []*rules.Rule, opts SARIFOptions) error {
	builtin := map[string]bool{}
	for _, r := range rules.Builtin() {
		builtin[r.ID] = true
	}
	index := map[string]int{}
	driverRules := make([]sarifRule, 0, len(ruleSet))
	for i, r := range ruleSet {
		index[r.ID] = i
		driverRules = append(driverRules, sarifRuleOf(r, builtin[r.ID]))
	}
	results := make([]sarifResult, 0, len(rep.Findings))
	fs := rep.Findings
	if opts.WithAllowed {
		fs = append(slices.Clone(fs), rep.Allowed...)
	}
	for _, f := range fs {
		i, ok := index[f.RuleID]
		if !ok {
			return fmt.Errorf("finding for rule %q, which is not in the rule set", f.RuleID)
		}
		f.Location.Path = path.Join(opts.URIPrefix, f.Location.Path)
		results = append(results, sarifResultOf(f, i))
	}
	inv := sarifInvocation{ExecutionSuccessful: true}
	for _, warn := range rep.Summary.Warnings {
		inv.ToolExecutionNotifications = append(inv.ToolExecutionNotifications,
			sarifNotification{Level: "warning", Message: sarifText{Text: warn}})
	}
	log := sarifLog{
		Schema:  sarifSchema,
		Version: sarifVersion,
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{
				Name:            "GitLeakGuard",
				Version:         rep.Tool.Version,
				SemanticVersion: semver(rep.Tool.Version),
				InformationURI:  infoURI,
				Rules:           driverRules,
			}},
			Invocations: []sarifInvocation{inv},
			Results:     results,
			// Columns count Unicode code points, not SARIF's default UTF-16
			// code units.
			ColumnKind: "unicodeCodePoints",
			Properties: map[string]any{"mode": rep.Mode},
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}

// securitySeverity is GitHub's numeric severity for a rule: 9.0 and up is
// critical, 7.0 high, 4.0 medium, below that low.
var securitySeverity = map[models.Severity]string{
	models.Critical: "9.5", models.High: "8.0", models.Medium: "5.5", models.Low: "3.0",
}

func level(s models.Severity) string {
	switch s {
	case models.Critical, models.High:
		return "error"
	case models.Medium:
		return "warning"
	}
	return "note"
}

func sarifRuleOf(r *rules.Rule, isBuiltin bool) sarifRule {
	kind, precision := "a credential with a recognisable format", "high"
	if r.Generic {
		kind, precision = "a value assigned to a name that suggests a secret", "medium"
	}
	help := fmt.Sprintf("%s: %s. Revoke or rotate the credential first: removing it from the code "+
		"does not remove it from Git history or from clones. Then load it from the environment or a "+
		"secret manager. If this is not a secret, add `gitleakguard:allow` and a reason to the line, "+
		"or an allowlist entry to .gitleakguard.yml.", r.Description, kind)
	sr := sarifRule{
		ID:                   r.ID,
		Name:                 pascal(r.ID),
		ShortDescription:     sarifText{Text: r.Description},
		FullDescription:      sarifText{Text: fmt.Sprintf("%s (%s).", r.Description, kind)},
		Help:                 sarifText{Text: help},
		DefaultConfiguration: sarifConfig{Level: level(r.Severity)},
		Properties: map[string]any{
			"tags":              append([]string{"security", "secret"}, r.Tags...),
			"precision":         precision,
			"security-severity": securitySeverity[r.Severity],
		},
	}
	if isBuiltin {
		sr.HelpURI = rulesDocURI
	}
	return sr
}

func sarifResultOf(f models.Finding, ruleIndex int) sarifResult {
	msg := fmt.Sprintf("%s found: %s", f.Description, f.Masked)
	props := map[string]any{"severity": string(f.Severity), "entropy": f.Entropy}
	if f.Commit != nil {
		msg += fmt.Sprintf(", added in commit %.12s (%s)", f.Commit.SHA, f.Commit.Date.Format("2006-01-02"))
		if f.Commits > 1 {
			msg += fmt.Sprintf(" and again in %d later", f.Commits-1)
		}
		props["commit"] = f.Commit.SHA
		props["commitDate"] = f.Commit.Date.Format("2006-01-02T15:04:05Z07:00")
		props["commitAuthor"] = f.Commit.Author
		props["commits"] = f.Commits
		msg += ". It stays in Git history after the file is changed: revoke it"
	} else {
		msg += ". Revoke or rotate it, then remove it"
	}
	res := sarifResult{
		RuleID:    f.RuleID,
		RuleIndex: ruleIndex,
		Level:     level(f.Severity),
		Message:   sarifText{Text: msg + "."},
		Locations: []sarifLocation{{PhysicalLocation: sarifPhysical{
			ArtifactLocation: sarifArtifact{URI: uriOf(f.Location.Path), URIBaseID: "%SRCROOT%"},
			Region: sarifRegion{
				StartLine: f.Location.StartLine, StartColumn: f.Location.StartColumn,
				EndLine: f.Location.EndLine, EndColumn: f.Location.EndColumn,
			},
		}}},
		PartialFingerprints: map[string]string{FingerprintKey: f.Fingerprint},
		Properties:          props,
	}
	switch {
	case f.AllowedBy != "" && strings.HasPrefix(f.AllowedBy, "inline "):
		res.Suppressions = []sarifSuppression{{Kind: "inSource", Status: "accepted", Justification: f.AllowedBy}}
	case f.AllowedBy != "":
		res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted", Justification: f.AllowedBy}}
	case f.FilteredBy != "":
		res.Suppressions = []sarifSuppression{{Kind: "external", Status: "accepted",
			Justification: "not a secret: " + f.FilteredBy}}
	}
	return res
}

// uriOf turns a slash-separated relative path into a relative URI
// reference: percent-encoded, and with ./ in front if the first segment
// holds a colon (so a:b.txt is not read as a URI with scheme a).
func uriOf(path string) string {
	return (&url.URL{Path: path}).String()
}

// pascal turns a rule ID (aws-access-key-id) into a SARIF rule name
// (AwsAccessKeyId).
func pascal(id string) string {
	var b strings.Builder
	for _, part := range strings.Split(id, "-") {
		if part != "" {
			b.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return b.String()
}

var semverRe = regexp.MustCompile(`^v?(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?)$`)

// semver returns the version without a leading v if it is a semantic
// version ("dev" builds have none).
func semver(v string) string {
	if m := semverRe.FindStringSubmatch(v); m != nil {
		return m[1]
	}
	return ""
}
