// Package allow decides which findings are waved through: allowlist entries
// from the config file, each with a reason.
//
// An entry matches a finding when every condition it sets matches: the path
// matches one of its globs, the rule is one of its rule IDs, the secret
// matches one of its regexes, the fingerprint is one of its fingerprints.
// Secret regexes see the full secret, so the check runs inside detection,
// before masking.
package allow

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/ignore"
)

// Entry is one allowlist entry.
type Entry struct {
	Reason       string
	Paths        []string // gitignore-style globs, relative to the scan root
	Rules        []string
	Secrets      []string // RE2 regexes on the full secret
	Fingerprints []string

	paths   ignore.List
	secrets []*regexp.Regexp
}

// List is a compiled allowlist. The zero value allows nothing.
type List struct {
	entries []Entry
}

// Compile validates the entries. Errors name the entry by its position
// (1-based) and the field.
func Compile(entries []Entry) (*List, error) {
	l := &List{}
	var errs []error
	for i, e := range entries {
		where := fmt.Sprintf("allow[%d]", i+1)
		if strings.TrimSpace(e.Reason) == "" {
			errs = append(errs, fmt.Errorf("%s.reason: required, so every exception is explained", where))
		}
		if len(e.Paths)+len(e.Secrets)+len(e.Fingerprints) == 0 {
			errs = append(errs, fmt.Errorf("%s: needs paths, secrets or fingerprints "+
				"(to turn a rule off everywhere, list it under disable)", where))
		}
		var err error
		e.paths, err = ignore.Parse("", strings.Join(e.Paths, "\n"))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s.paths: %w", where, err))
		}
		for _, p := range e.Paths {
			if strings.TrimSpace(p) == "" || strings.HasPrefix(strings.TrimSpace(p), "#") || strings.Contains(p, "\n") {
				errs = append(errs, fmt.Errorf("%s.paths: %q is not a glob", where, p))
			}
		}
		e.secrets = nil
		for j, s := range e.Secrets {
			re, err := regexp.Compile(s)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s.secrets[%d]: %w", where, j+1, err))
				continue
			}
			e.secrets = append(e.secrets, re)
		}
		l.entries = append(l.entries, e)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return l, nil
}

// Len is the number of entries.
func (l *List) Len() int {
	if l == nil {
		return 0
	}
	return len(l.entries)
}

// Match returns the reason of the first entry that allows the finding.
func (l *List) Match(ruleID, path, secret, fingerprint string) (reason string, ok bool) {
	if l == nil {
		return "", false
	}
	for _, e := range l.entries {
		if e.matches(ruleID, path, secret, fingerprint) {
			return e.Reason, true
		}
	}
	return "", false
}

func (e *Entry) matches(ruleID, path, secret, fingerprint string) bool {
	if len(e.Rules) > 0 && !slices.Contains(e.Rules, ruleID) {
		return false
	}
	if len(e.Paths) > 0 && !e.paths.MatchFile(path) {
		return false
	}
	if len(e.Fingerprints) > 0 && !slices.Contains(e.Fingerprints, fingerprint) {
		return false
	}
	if len(e.secrets) > 0 && !slices.ContainsFunc(e.secrets, func(re *regexp.Regexp) bool { return re.MatchString(secret) }) {
		return false
	}
	return true
}
