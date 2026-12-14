// Package rules defines detection rules and the built-in rule set.
//
// A rule is a Go regular expression (RE2: linear-time, so a rule cannot
// backtrack catastrophically on a crafted file) plus cheap literal keywords
// that must appear before the regex is run at all. The part of a match that
// is the secret is the group named "secret"; a pattern may name several
// alternatives "secret", and the first that took part in the match is used.
package rules

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// SecretGroup is the capture group name that marks the secret in a pattern.
const SecretGroup = "secret"

// NameGroup optionally marks the name a secret is assigned to
// (`db_password` in `db_password = "..."`), for the identifier filter.
const NameGroup = "name"

// Rule is one kind of credential.
type Rule struct {
	ID          string
	Description string
	Severity    models.Severity
	Pattern     string
	// Keywords are literals, one of which must appear (case-insensitively)
	// in the text before Pattern is tried.
	Keywords []string
	// Generic marks rules whose secrets may be human-chosen (passwords):
	// their findings are fingerprinted by line, not by a hash of the value,
	// and they give way to a format rule that matched the same text.
	Generic bool
	// MultiLine rules run over the whole text; the others run only on the
	// lines that contain one of their keywords, which is much faster.
	MultiLine bool
	// MinEntropy is the lowest Shannon entropy, in bits per character, a
	// secret must have; 0 means no minimum (docs/design.md, filtering).
	MinEntropy float64
	Tags       []string

	re     *regexp.Regexp
	groups []int // indexes of the "secret" groups
	names  []int // indexes of the "name" groups
}

// Compile validates the rule and prepares its regex.
func (r *Rule) Compile() error {
	var errs []error
	if !validID(r.ID) {
		errs = append(errs, fmt.Errorf("id %q must be lowercase letters, digits and dashes", r.ID))
	}
	if r.Description == "" {
		errs = append(errs, errors.New("description is empty"))
	}
	if r.Severity.Rank() == len(models.Severities) {
		errs = append(errs, fmt.Errorf("unknown severity %q", r.Severity))
	}
	if r.MinEntropy < 0 || r.MinEntropy > 8 {
		errs = append(errs, fmt.Errorf("entropy %v must be between 0 and 8 bits per character", r.MinEntropy))
	}
	if len(r.Keywords) == 0 {
		errs = append(errs, errors.New("no keywords: every rule needs at least one literal to prefilter on"))
	}
	for i, k := range r.Keywords {
		if strings.TrimSpace(k) == "" {
			errs = append(errs, fmt.Errorf("keyword %d is empty", i+1))
		}
		r.Keywords[i] = strings.ToLower(k)
	}
	re, err := regexp.Compile(r.Pattern)
	if err != nil {
		errs = append(errs, fmt.Errorf("pattern: %w", err))
	} else {
		r.re, r.groups, r.names = re, nil, nil
		for i, name := range re.SubexpNames() {
			switch name {
			case SecretGroup:
				r.groups = append(r.groups, i)
			case NameGroup:
				r.names = append(r.names, i)
			}
		}
		if len(r.groups) == 0 {
			errs = append(errs, fmt.Errorf("pattern has no (?P<%s>...) group", SecretGroup))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("rule %q: %w", r.ID, err)
	}
	return nil
}

// Regexp returns the compiled pattern (nil before Compile).
func (r *Rule) Regexp() *regexp.Regexp { return r.re }

// SecretSpan returns the byte offsets of the secret in a match given by
// FindAllStringSubmatchIndex, or ok=false if no secret group took part.
func (r *Rule) SecretSpan(m []int) (start, end int, ok bool) {
	for _, g := range r.groups {
		if m[2*g] >= 0 && m[2*g+1] > m[2*g] {
			return m[2*g], m[2*g+1], true
		}
	}
	return 0, 0, false
}

// NameSpan returns the byte offsets of the name group in a match, if the
// pattern has one and it took part.
func (r *Rule) NameSpan(m []int) (start, end int, ok bool) {
	for _, g := range r.names {
		if m[2*g] >= 0 && m[2*g+1] > m[2*g] {
			return m[2*g], m[2*g+1], true
		}
	}
	return 0, 0, false
}

func validID(id string) bool {
	if id == "" || id[0] == '-' || id[len(id)-1] == '-' {
		return false
	}
	for _, c := range id {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

// Compile compiles a set of rules, rejecting duplicate IDs.
func Compile(rs []Rule) ([]*Rule, error) {
	out := make([]*Rule, 0, len(rs))
	seen := map[string]bool{}
	var errs []error
	for i := range rs {
		r := rs[i]
		r.Keywords = append([]string(nil), r.Keywords...) // do not modify the caller's slice
		if err := r.Compile(); err != nil {
			errs = append(errs, err)
			continue
		}
		if seen[r.ID] {
			errs = append(errs, fmt.Errorf("rule %q is defined twice", r.ID))
			continue
		}
		seen[r.ID] = true
		out = append(out, &r)
	}
	return out, errors.Join(errs...)
}
