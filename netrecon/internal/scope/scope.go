// Package scope loads the scope file that lists which hosts and networks a
// scan is authorized to touch, and refuses any target outside it. Every check
// here runs before the scanner sends a single packet.
package scope

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Broadest prefixes a scope entry may use. Anything wider is almost certainly
// a mistake and would make the scope meaningless (0.0.0.0/0 allows the whole
// internet).
const (
	MinIPv4PrefixBits = 8
	MinIPv6PrefixBits = 32
)

// Resolver looks up the addresses of a hostname. *net.Resolver satisfies it;
// tests use a fake so that they never touch real DNS.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// file is the on-disk YAML layout of a scope file.
type file struct {
	Name  string   `yaml:"name"`
	Allow []string `yaml:"allow"`
}

// Scope is a parsed scope file.
type Scope struct {
	name     string
	entries  []string       // as written, for the report
	prefixes []netip.Prefix // CIDRs, and single IPs as /32 or /128
	hosts    []string       // normalized hostnames
}

// Load reads and parses the scope file at path.
func Load(path string) (*Scope, error) {
	f, err := os.Open(path) //nolint:gosec // the path is the user's own --scope-file
	if err != nil {
		return nil, fmt.Errorf("open scope file: %w", err)
	}
	defer func() { _ = f.Close() }()
	s, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("scope file %s: %w", path, err)
	}
	return s, nil
}

// Parse reads a scope file. Unknown keys are an error so that a typo such as
// "alow:" cannot silently produce an empty scope.
func Parse(r io.Reader) (*Scope, error) {
	var f file
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("file is empty; it needs an allow list")
		}
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	if len(f.Allow) == 0 {
		return nil, errors.New("allow list is empty; add the hosts and CIDRs you are authorized to scan")
	}

	s := &Scope{name: f.Name}
	var errs []error
	for _, raw := range f.Allow {
		entry := strings.TrimSpace(raw)
		if err := s.add(entry); err != nil {
			errs = append(errs, fmt.Errorf("allow entry %q: %w", raw, err))
			continue
		}
		s.entries = append(s.entries, entry)
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Scope) add(entry string) error {
	switch kind, err := classify(entry); {
	case err != nil:
		return err
	case kind == kindCIDR:
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return err
		}
		p = p.Masked()
		minBits := MinIPv4PrefixBits
		if p.Addr().Is6() {
			minBits = MinIPv6PrefixBits
		}
		if p.Bits() < minBits {
			return fmt.Errorf("network is too broad; use /%d or narrower", minBits)
		}
		s.prefixes = append(s.prefixes, p)
	case kind == kindIP:
		a, err := netip.ParseAddr(entry)
		if err != nil {
			return err
		}
		a = a.Unmap().WithZone("")
		s.prefixes = append(s.prefixes, netip.PrefixFrom(a, a.BitLen()))
	default:
		s.hosts = append(s.hosts, normalizeHost(entry))
	}
	return nil
}

// Name returns the optional name given in the scope file.
func (s *Scope) Name() string { return s.name }

// Entries returns the allow list as written in the file, for reports.
func (s *Scope) Entries() []string { return append([]string(nil), s.entries...) }

// OutOfScopeError lists the targets that the scope file does not allow.
type OutOfScopeError struct {
	Targets []string
}

func (e *OutOfScopeError) Error() string {
	const show = 10
	list := e.Targets
	more := ""
	if len(list) > show {
		more = fmt.Sprintf(" and %d more", len(list)-show)
		list = list[:show]
	}
	return fmt.Sprintf("%d target(s) are outside the scope file and were refused: %s%s",
		len(e.Targets), strings.Join(list, ", "), more)
}

// contains reports whether addr is inside one of the allowed networks or is
// one of the allowed hosts' addresses.
func (s *Scope) contains(addr netip.Addr, hostIPs map[netip.Addr]bool) bool {
	addr = addr.Unmap().WithZone("")
	for _, p := range s.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return hostIPs[addr]
}

// resolveHosts resolves the scope's hostnames once. A name that does not
// resolve simply allows nothing; it is not an error, because the scan may not
// need it.
func (s *Scope) resolveHosts(ctx context.Context, res Resolver) (map[string][]netip.Addr, map[netip.Addr]bool) {
	byName := make(map[string][]netip.Addr, len(s.hosts))
	all := make(map[netip.Addr]bool)
	for _, h := range s.hosts {
		addrs, err := res.LookupNetIP(ctx, "ip", h)
		if err != nil {
			continue
		}
		for i, a := range addrs {
			a = a.Unmap().WithZone("")
			addrs[i] = a
			all[a] = true
		}
		byName[h] = addrs
	}
	return byName, all
}

func normalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ".")
}
