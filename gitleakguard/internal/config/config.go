// Package config loads .gitleakguard.yml: custom rules, disabled and
// overridden built-in rules, and allowlists.
//
// Validation is strict: an unknown key, a bad regex, an unknown rule ID or
// severity is an error that names where it is, because a typo in a security
// tool's config should fail loudly, not silently scan with defaults.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/allow"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// FileNames are looked for, in order, in the scan root.
var FileNames = []string{".gitleakguard.yml", ".gitleakguard.yaml"}

// MaxSize is the largest config file accepted.
const MaxSize = 1 << 20

// File is the config file's structure.
type File struct {
	Version  int                 `yaml:"version"`
	Rules    []RuleSpec          `yaml:"rules"`
	Disable  []string            `yaml:"disable"`
	Override map[string]Override `yaml:"override"`
	Allow    []AllowSpec         `yaml:"allow"`
}

// RuleSpec is a custom rule.
type RuleSpec struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Severity    string   `yaml:"severity"`
	Pattern     string   `yaml:"pattern"`
	Keywords    []string `yaml:"keywords"`
	Generic     bool     `yaml:"generic"`
	MultiLine   bool     `yaml:"multiline"`
	Entropy     float64  `yaml:"entropy"`
	Tags        []string `yaml:"tags"`
}

// Override changes a built-in rule.
type Override struct {
	Severity    string `yaml:"severity"`
	Description string `yaml:"description"`
}

// AllowSpec is an allowlist entry.
type AllowSpec struct {
	Reason       string   `yaml:"reason"`
	Paths        []string `yaml:"paths"`
	Rules        []string `yaml:"rules"`
	Secrets      []string `yaml:"secrets"`
	Fingerprints []string `yaml:"fingerprints"`
}

// Config is a loaded, validated configuration.
type Config struct {
	Path  string // file it came from; "" for the defaults
	Rules []*rules.Rule
	Allow *allow.List
}

// Default is the configuration with no file: the built-in rules.
func Default() (*Config, error) {
	rs, err := rules.Compile(rules.Builtin())
	if err != nil {
		return nil, err
	}
	return &Config{Rules: rs, Allow: &allow.List{}}, nil
}

// Find returns the config file in dir, or "" if there is none.
func Find(dir string) (string, error) {
	for _, name := range FileNames {
		p := filepath.Join(dir, name)
		info, err := os.Stat(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() {
			return "", fmt.Errorf("%s is not a regular file", p)
		}
		return p, nil
	}
	return "", nil
}

// Load reads and validates a config file.
func Load(path string) (*Config, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names the config file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%s: larger than %d bytes", path, MaxSize)
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	cfg.Path = path
	return cfg, nil
}

// Parse validates config file contents.
func Parse(data []byte) (*Config, error) {
	var file File
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&file); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s", strings.TrimPrefix(err.Error(), "yaml: "))
	}
	return build(file)
}

func build(file File) (*Config, error) {
	var errs []error
	if file.Version != 0 && file.Version != 1 {
		errs = append(errs, fmt.Errorf("version: %d is not supported (want 1)", file.Version))
	}
	builtin := rules.Builtin()
	known := map[string]bool{}
	for _, r := range builtin {
		known[r.ID] = true
	}
	for i, id := range file.Disable {
		if !known[id] {
			errs = append(errs, fmt.Errorf("disable[%d]: %q is not a built-in rule", i+1, id))
		}
	}
	overrideIDs := make([]string, 0, len(file.Override))
	for id := range file.Override {
		overrideIDs = append(overrideIDs, id)
	}
	slices.Sort(overrideIDs)
	var all []rules.Rule
	for _, r := range builtin {
		if slices.Contains(file.Disable, r.ID) {
			continue
		}
		if o, ok := file.Override[r.ID]; ok {
			if o.Severity != "" {
				s, err := models.ParseSeverity(o.Severity)
				if err != nil {
					errs = append(errs, fmt.Errorf("override.%s.severity: %w", r.ID, err))
				}
				r.Severity = s
			}
			if o.Description != "" {
				r.Description = o.Description
			}
		}
		all = append(all, r)
	}
	for _, id := range overrideIDs {
		switch {
		case !known[id]:
			errs = append(errs, fmt.Errorf("override.%s: not a built-in rule", id))
		case slices.Contains(file.Disable, id):
			errs = append(errs, fmt.Errorf("override.%s: the rule is also disabled", id))
		}
	}
	custom := make([]rules.Rule, 0, len(file.Rules))
	for i, spec := range file.Rules {
		where := fmt.Sprintf("rules[%d]", i+1)
		if spec.ID != "" {
			where += " (" + spec.ID + ")"
		}
		if known[spec.ID] {
			errs = append(errs, fmt.Errorf("%s: id is a built-in rule; use override or disable", where))
			continue
		}
		sev, err := models.ParseSeverity(spec.Severity)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s.severity: %w", where, err))
			continue
		}
		r := rules.Rule{ID: spec.ID, Description: spec.Description, Severity: sev, Pattern: spec.Pattern,
			Keywords: spec.Keywords, Generic: spec.Generic, MultiLine: spec.MultiLine, MinEntropy: spec.Entropy,
			Tags: spec.Tags}
		if err := r.Compile(); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, errors.Unwrap(err)))
			continue
		}
		custom = append(custom, r)
	}
	// Custom rules go before the built-in generic rule, so generic findings
	// still give way to them; order otherwise only affects ties.
	generic := slices.IndexFunc(all, func(r rules.Rule) bool { return r.Generic })
	if generic < 0 {
		generic = len(all)
	}
	all = slices.Concat(all[:generic], custom, all[generic:])
	compiled, err := rules.Compile(all)
	if err != nil {
		errs = append(errs, err)
	}
	entries := make([]allow.Entry, len(file.Allow))
	for i, a := range file.Allow {
		for j, id := range a.Rules {
			if !slices.ContainsFunc(all, func(r rules.Rule) bool { return r.ID == id }) {
				errs = append(errs, fmt.Errorf("allow[%d].rules[%d]: %q is not an enabled rule", i+1, j+1, id))
			}
		}
		entries[i] = allow.Entry{Reason: a.Reason, Paths: a.Paths, Rules: a.Rules, Secrets: a.Secrets, Fingerprints: a.Fingerprints}
	}
	list, err := allow.Compile(entries)
	if err != nil {
		errs = append(errs, err)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return &Config{Rules: compiled, Allow: list}, nil
}
