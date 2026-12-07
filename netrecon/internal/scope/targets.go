package scope

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// MaxTargets caps how many addresses one run may expand to (a /16).
const MaxTargets = 1 << 16

type kind int

const (
	kindHost kind = iota
	kindIP
	kindCIDR
)

var hostnameRE = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\.?$`)

// classify says whether s is a CIDR, an IP or a hostname, and rejects
// anything else (URLs, host:port, empty strings) with a helpful message.
func classify(s string) (kind, error) {
	switch {
	case s == "":
		return 0, errors.New("empty entry")
	case strings.Contains(s, "/"):
		if strings.Contains(s, "://") {
			return 0, errors.New("looks like a URL; give the hostname only")
		}
		if _, err := netip.ParsePrefix(s); err != nil {
			return 0, fmt.Errorf("not a valid CIDR: %w", err)
		}
		return kindCIDR, nil
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return kindIP, nil
	}
	if strings.Contains(s, ":") {
		return 0, errors.New("not a valid IP or hostname (give ports with --ports, not host:port)")
	}
	if len(s) > 253 || !hostnameRE.MatchString(s) {
		return 0, errors.New("not a valid IP, CIDR or hostname")
	}
	return kindHost, nil
}

// Authorize expands the user's target list (hosts, IPs and CIDRs) into
// individual addresses and checks every one against the scope. It returns the
// targets only if all of them are allowed; otherwise it returns an
// *OutOfScopeError naming the refused ones, and the caller must not scan.
//
// A hostname target is allowed only if every address it resolves to is in
// scope. A hostname that is itself listed in the scope uses the addresses
// resolved for that entry, so both lookups cannot disagree.
func (s *Scope) Authorize(ctx context.Context, res Resolver, specs []string) ([]models.Target, error) {
	hostAddrs, hostIPs := s.resolveHosts(ctx, res)

	var (
		targets []models.Target
		refused []string
		seen    = make(map[netip.Addr]bool)
		errs    []error
	)
	add := func(host string, addr netip.Addr) {
		addr = addr.Unmap().WithZone("")
		if seen[addr] {
			return
		}
		seen[addr] = true
		if !s.contains(addr, hostIPs) {
			refused = append(refused, models.Target{Host: host, IP: addrIP(addr)}.String())
			return
		}
		targets = append(targets, models.Target{Host: host, IP: addrIP(addr)})
	}

	for _, raw := range specs {
		spec := strings.TrimSpace(raw)
		k, err := classify(spec)
		if err != nil {
			errs = append(errs, fmt.Errorf("target %q: %w", raw, err))
			continue
		}
		switch k {
		case kindCIDR:
			p := netip.MustParsePrefix(spec).Masked()
			hostBits := p.Addr().BitLen() - p.Bits()
			if hostBits > 16 || len(seen)+(1<<hostBits) > MaxTargets {
				errs = append(errs, fmt.Errorf("target %q: too many addresses; a run may cover at most %d", raw, MaxTargets))
				continue
			}
			for a := p.Addr(); a.IsValid() && p.Contains(a); a = a.Next() {
				add(a.String(), a)
			}
		case kindIP:
			a := netip.MustParseAddr(spec).Unmap().WithZone("")
			add(a.String(), a)
		case kindHost:
			name := normalizeHost(spec)
			addrs, ok := hostAddrs[name]
			if !ok {
				addrs, err = res.LookupNetIP(ctx, "ip", name)
				if err != nil {
					errs = append(errs, fmt.Errorf("target %q: could not resolve: %w", raw, err))
					continue
				}
			}
			if len(addrs) == 0 {
				errs = append(errs, fmt.Errorf("target %q: resolved to no addresses", raw))
				continue
			}
			for _, a := range addrs {
				add(name, a)
			}
		}
		if len(seen) > MaxTargets {
			errs = append(errs, fmt.Errorf("targets expand to more than %d addresses", MaxTargets))
			break
		}
	}

	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	if len(refused) > 0 {
		return nil, &OutOfScopeError{Targets: refused}
	}
	return targets, nil
}

func addrIP(a netip.Addr) net.IP {
	return net.IP(a.AsSlice())
}
