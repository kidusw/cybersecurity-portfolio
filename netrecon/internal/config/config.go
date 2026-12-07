// Package config holds the scan settings taken from the command line and
// validates them before anything touches the network.
package config

import (
	"errors"
	"fmt"
	"time"
)

// Defaults are deliberately conservative; see docs/PLAN.md, Safety rules.
const (
	DefaultPorts       = "top100"
	DefaultTimeout     = 2 * time.Second
	DefaultConcurrency = 100
	DefaultRate        = 50
	DefaultFormat      = FormatJSON
)

// Upper limits that stop a typo from turning into a flood.
const (
	MaxTimeout     = 30 * time.Second
	MaxConcurrency = 1000
	MaxRate        = 1000
)

// Report formats.
const (
	FormatJSON = "json"
	FormatHTML = "html"
)

// Config is everything a scan needs, after flag parsing.
type Config struct {
	Targets     []string      // hosts, IPs and CIDRs as given by the user
	PortSpec    string        // raw --ports value
	Ports       []int         // parsed by Validate
	Timeout     time.Duration // per-connection timeout
	Concurrency int           // simultaneous connections
	Rate        int           // new connections per second
	ScopeFile   string        // path to scope.yaml
	Output      string        // report path; empty or "-" means stdout
	Format      string        // FormatJSON or FormatHTML
	All         bool          // report closed and filtered ports too, not just open ones
	NoService   bool          // skip banner grabbing and service identification
	NoDNS       bool          // skip DNS record lookups for hostname targets
	NoTLS       bool          // skip TLS handshakes and certificate checks
}

// Default returns a Config with the default settings and no targets.
func Default() Config {
	return Config{
		PortSpec:    DefaultPorts,
		Timeout:     DefaultTimeout,
		Concurrency: DefaultConcurrency,
		Rate:        DefaultRate,
		Format:      DefaultFormat,
	}
}

// Validate checks every setting, parses PortSpec into Ports and returns all
// problems at once, joined.
func (c *Config) Validate() error {
	var errs []error
	if len(c.Targets) == 0 {
		errs = append(errs, errors.New("no targets: pass --targets"))
	}
	if c.ScopeFile == "" {
		errs = append(errs, errors.New("no scope file: pass --scope-file (every scan needs one)"))
	}
	ports, err := ParsePorts(c.PortSpec)
	if err != nil {
		errs = append(errs, fmt.Errorf("--ports: %w", err))
	}
	c.Ports = ports
	if c.Timeout <= 0 || c.Timeout > MaxTimeout {
		errs = append(errs, fmt.Errorf("--timeout must be above 0 and at most %s, got %s", MaxTimeout, c.Timeout))
	}
	if c.Concurrency < 1 || c.Concurrency > MaxConcurrency {
		errs = append(errs, fmt.Errorf("--concurrency must be 1-%d, got %d", MaxConcurrency, c.Concurrency))
	}
	if c.Rate < 1 || c.Rate > MaxRate {
		errs = append(errs, fmt.Errorf("--rate must be 1-%d connections per second, got %d", MaxRate, c.Rate))
	}
	if c.Format != FormatJSON && c.Format != FormatHTML {
		errs = append(errs, fmt.Errorf("--format must be %q or %q, got %q", FormatJSON, FormatHTML, c.Format))
	}
	return errors.Join(errs...)
}
