package config

import (
	"strings"
	"testing"
	"time"
)

func validConfig() Config {
	c := Default()
	c.Targets = []string{"127.0.0.1"}
	c.ScopeFile = "scope.yaml"
	return c
}

func TestDefaultsAreConservative(t *testing.T) {
	c := Default()
	if c.Concurrency != 100 || c.Rate != 50 || c.Timeout != 2*time.Second {
		t.Errorf("defaults changed: concurrency=%d rate=%d timeout=%s; update docs/PLAN.md too",
			c.Concurrency, c.Rate, c.Timeout)
	}
}

func TestValidate(t *testing.T) {
	tests := []struct {
		name    string
		modify  func(*Config)
		wantErr string // substring; empty means valid
	}{
		{name: "valid defaults", modify: func(*Config) {}},
		{name: "html format", modify: func(c *Config) { c.Format = FormatHTML }},
		{name: "limits are inclusive", modify: func(c *Config) {
			c.Timeout, c.Concurrency, c.Rate = MaxTimeout, MaxConcurrency, MaxRate
		}},
		{name: "no targets", modify: func(c *Config) { c.Targets = nil }, wantErr: "no targets"},
		{name: "no scope file", modify: func(c *Config) { c.ScopeFile = "" }, wantErr: "no scope file"},
		{name: "bad ports", modify: func(c *Config) { c.PortSpec = "0" }, wantErr: "--ports"},
		{name: "zero timeout", modify: func(c *Config) { c.Timeout = 0 }, wantErr: "--timeout"},
		{name: "huge timeout", modify: func(c *Config) { c.Timeout = time.Hour }, wantErr: "--timeout"},
		{name: "zero concurrency", modify: func(c *Config) { c.Concurrency = 0 }, wantErr: "--concurrency"},
		{name: "huge concurrency", modify: func(c *Config) { c.Concurrency = MaxConcurrency + 1 }, wantErr: "--concurrency"},
		{name: "zero rate", modify: func(c *Config) { c.Rate = 0 }, wantErr: "--rate"},
		{name: "huge rate", modify: func(c *Config) { c.Rate = MaxRate + 1 }, wantErr: "--rate"},
		{name: "unknown format", modify: func(c *Config) { c.Format = "xml" }, wantErr: "--format"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := validConfig()
			tc.modify(&c)
			err := c.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Validate() = %v, want nil", err)
				}
				if len(c.Ports) == 0 {
					t.Error("Validate() did not fill Ports")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Validate() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	c := Config{}
	err := c.Validate()
	if err == nil {
		t.Fatal("Validate() on an empty Config returned nil")
	}
	for _, want := range []string{"no targets", "no scope file", "--ports", "--timeout", "--concurrency", "--rate", "--format"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}
