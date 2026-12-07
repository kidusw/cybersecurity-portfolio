package scope

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeResolver answers from a map and counts lookups. Unknown names fail, so
// no test ever reaches real DNS.
type fakeResolver struct {
	answers map[string][]string
	calls   map[string]int
}

func (f *fakeResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[host]++
	ips, ok := f.answers[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	addrs := make([]netip.Addr, len(ips))
	for i, ip := range ips {
		addrs[i] = netip.MustParseAddr(ip)
	}
	return addrs, nil
}

func mustParse(t *testing.T, yml string) *Scope {
	t.Helper()
	s, err := Parse(strings.NewReader(yml))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return s
}

func TestParse(t *testing.T) {
	tests := []struct {
		name    string
		yml     string
		wantErr string // substring; empty means valid
	}{
		{name: "cidr ip and host", yml: "name: lab\nallow:\n  - 10.0.0.0/24\n  - 192.168.1.5\n  - scanme.nmap.org\n"},
		{name: "ipv6", yml: "allow: [\"2001:db8::/64\", \"::1\"]"},
		{name: "unmasked cidr is fine", yml: "allow: [10.0.0.7/24]"},
		{name: "empty file", yml: "", wantErr: "empty"},
		{name: "no allow list", yml: "name: x\n", wantErr: "allow list is empty"},
		{name: "empty allow list", yml: "allow: []\n", wantErr: "allow list is empty"},
		{name: "typo in key", yml: "alow:\n  - 10.0.0.1\n", wantErr: "invalid YAML"},
		{name: "not yaml", yml: "allow: [unclosed", wantErr: "invalid YAML"},
		{name: "whole internet", yml: "allow: [0.0.0.0/0]", wantErr: "too broad"},
		{name: "too broad v4", yml: "allow: [10.0.0.0/7]", wantErr: "too broad"},
		{name: "too broad v6", yml: "allow: [\"::/0\"]", wantErr: "too broad"},
		{name: "bad cidr", yml: "allow: [10.0.0.0/33]", wantErr: "not a valid CIDR"},
		{name: "url", yml: "allow: [\"https://example.com/\"]", wantErr: "URL"},
		{name: "host and port", yml: "allow: [\"example.com:22\"]", wantErr: "host:port"},
		{name: "junk", yml: "allow: [\"exa mple\"]", wantErr: "not a valid"},
		{name: "empty entry", yml: "allow: [\"\"]", wantErr: "empty entry"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse(strings.NewReader(tc.yml))
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("Parse() = %v, want nil", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("Parse() = %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(path, []byte("name: lab\nallow: [127.0.0.1]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if s.Name() != "lab" || len(s.Entries()) != 1 {
		t.Errorf("got name %q entries %v", s.Name(), s.Entries())
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml")); err == nil {
		t.Error("Load of a missing file returned nil error")
	}
}

func TestAuthorize(t *testing.T) {
	const scopeYAML = `
allow:
  - 10.0.0.0/30
  - 192.168.1.10
  - "2001:db8::/120"
  - lab.example
`
	res := &fakeResolver{answers: map[string][]string{
		"lab.example":   {"172.16.0.5"},
		"alias.example": {"192.168.1.10"},            // resolves into scope
		"cdn.example":   {"192.168.1.10", "8.8.8.8"}, // one address outside
		"evil.example":  {"8.8.4.4"},
		"empty.example": {},
	}}

	tests := []struct {
		name      string
		targets   []string
		wantIPs   []string // in order
		wantHosts []string // optional, same order as wantIPs
		refused   []string // expected OutOfScopeError entries
		wantErr   string   // other error substring
	}{
		{name: "single ip", targets: []string{"192.168.1.10"}, wantIPs: []string{"192.168.1.10"}},
		{name: "ip inside cidr", targets: []string{"10.0.0.2"}, wantIPs: []string{"10.0.0.2"}},
		{name: "cidr expands to every address", targets: []string{"10.0.0.0/30"},
			wantIPs: []string{"10.0.0.0", "10.0.0.1", "10.0.0.2", "10.0.0.3"}},
		{name: "smaller cidr inside scope", targets: []string{"10.0.0.2/31"}, wantIPs: []string{"10.0.0.2", "10.0.0.3"}},
		{name: "single-address cidr", targets: []string{"192.168.1.10/32"}, wantIPs: []string{"192.168.1.10"}},
		{name: "ipv6", targets: []string{"2001:db8::ff"}, wantIPs: []string{"2001:db8::ff"}},
		{name: "allowed hostname", targets: []string{"lab.example"},
			wantIPs: []string{"172.16.0.5"}, wantHosts: []string{"lab.example"}},
		{name: "hostname case and trailing dot", targets: []string{"LAB.Example."}, wantIPs: []string{"172.16.0.5"}},
		{name: "hostname resolving into scope", targets: []string{"alias.example"},
			wantIPs: []string{"192.168.1.10"}, wantHosts: []string{"alias.example"}},
		{name: "duplicates scanned once", targets: []string{"192.168.1.10", "alias.example", "10.0.0.1", "10.0.0.0/30"},
			wantIPs: []string{"192.168.1.10", "10.0.0.1", "10.0.0.0", "10.0.0.2", "10.0.0.3"}},

		{name: "ip outside", targets: []string{"8.8.8.8"}, refused: []string{"8.8.8.8"}},
		{name: "cidr larger than scope", targets: []string{"10.0.0.0/29"},
			refused: []string{"10.0.0.4", "10.0.0.5", "10.0.0.6", "10.0.0.7"}},
		{name: "one bad target refuses the run", targets: []string{"192.168.1.10", "1.1.1.1"}, refused: []string{"1.1.1.1"}},
		{name: "hostname resolving outside", targets: []string{"evil.example"}, refused: []string{"evil.example (8.8.4.4)"}},
		{name: "hostname with one address outside", targets: []string{"cdn.example"}, refused: []string{"cdn.example (8.8.8.8)"}},
		{name: "ipv4-mapped ipv6 is checked as ipv4", targets: []string{"::ffff:8.8.8.8"}, refused: []string{"8.8.8.8"}},

		{name: "unresolvable hostname", targets: []string{"nope.example"}, wantErr: "could not resolve"},
		{name: "hostname with no addresses", targets: []string{"empty.example"}, wantErr: "no addresses"},
		{name: "url target", targets: []string{"http://lab.example/"}, wantErr: "URL"},
		{name: "host:port target", targets: []string{"lab.example:80"}, wantErr: "host:port"},
		{name: "too many addresses", targets: []string{"10.0.0.0/8"}, wantErr: "too many addresses"},
		{name: "too many ipv6 addresses", targets: []string{"2001:db8::/64"}, wantErr: "too many addresses"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			s := mustParse(t, scopeYAML)
			got, err := s.Authorize(context.Background(), res, tc.targets)

			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Authorize() error = %v, want %q", err, tc.wantErr)
				}
				return
			}
			if tc.refused != nil {
				var oos *OutOfScopeError
				if !errors.As(err, &oos) {
					t.Fatalf("Authorize() error = %v, want *OutOfScopeError", err)
				}
				if got != nil {
					t.Errorf("Authorize() returned targets %v alongside a refusal", got)
				}
				if strings.Join(oos.Targets, "|") != strings.Join(tc.refused, "|") {
					t.Errorf("refused = %v, want %v", oos.Targets, tc.refused)
				}
				return
			}
			if err != nil {
				t.Fatalf("Authorize() = %v", err)
			}
			var ips, hosts []string
			for _, tg := range got {
				ips = append(ips, tg.IP.String())
				hosts = append(hosts, tg.Host)
			}
			if strings.Join(ips, " ") != strings.Join(tc.wantIPs, " ") {
				t.Errorf("IPs = %v, want %v", ips, tc.wantIPs)
			}
			if tc.wantHosts != nil && strings.Join(hosts, " ") != strings.Join(tc.wantHosts, " ") {
				t.Errorf("hosts = %v, want %v", hosts, tc.wantHosts)
			}
		})
	}
}

func TestAuthorizeReusesScopeLookup(t *testing.T) {
	res := &fakeResolver{answers: map[string][]string{"lab.example": {"172.16.0.5"}}}
	s := mustParse(t, "allow: [lab.example]")
	if _, err := s.Authorize(context.Background(), res, []string{"lab.example"}); err != nil {
		t.Fatal(err)
	}
	if n := res.calls["lab.example"]; n != 1 {
		t.Errorf("lab.example was resolved %d times, want 1 (scope and target must share one answer)", n)
	}
}

func TestOutOfScopeErrorTruncates(t *testing.T) {
	e := &OutOfScopeError{}
	for i := 0; i < 15; i++ {
		e.Targets = append(e.Targets, "10.9.9.9")
	}
	msg := e.Error()
	if !strings.Contains(msg, "15 target(s)") || !strings.Contains(msg, "and 5 more") {
		t.Errorf("unexpected message: %s", msg)
	}
}
