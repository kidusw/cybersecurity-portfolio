// Package dns looks up the A, AAAA, MX, NS and TXT records of a hostname and
// the PTR (reverse) records of its addresses. Queries go to the system's
// resolver, never to the scanned hosts themselves.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// Record types, in the order they appear in a report.
const (
	TypeA    = "A"
	TypeAAAA = "AAAA"
	TypeMX   = "MX"
	TypeNS   = "NS"
	TypeTXT  = "TXT"
	TypePTR  = "PTR"
)

// MaxPTR caps reverse lookups per hostname, so a name with hundreds of
// addresses cannot turn into hundreds of queries.
const MaxPTR = 8

// maxValue caps the length of one record value (TXT records can be long).
const maxValue = 512

// Resolver is the subset of *net.Resolver that Lookup uses. Tests pass a
// fake so that they never touch real DNS.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupNS(ctx context.Context, name string) ([]*net.NS, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// Lookup queries every record type for host, each bounded by timeout, and
// returns the answers in type order (A, AAAA, MX, NS, TXT, PTR). A name with
// no records of a type is normal and not an error; other failures (timeouts,
// SERVFAIL) are returned joined, alongside whatever did answer.
func Lookup(ctx context.Context, r Resolver, host string, timeout time.Duration) ([]models.DNSRecord, error) {
	forward := []struct {
		typ string
		fn  func(context.Context) ([]models.DNSRecord, error)
	}{
		{TypeA, func(ctx context.Context) ([]models.DNSRecord, error) { return lookupIP(ctx, r, "ip4", TypeA, host) }},
		{TypeAAAA, func(ctx context.Context) ([]models.DNSRecord, error) { return lookupIP(ctx, r, "ip6", TypeAAAA, host) }},
		{TypeMX, func(ctx context.Context) ([]models.DNSRecord, error) {
			mxs, err := r.LookupMX(ctx, host)
			recs := make([]models.DNSRecord, 0, len(mxs))
			for _, mx := range mxs {
				recs = append(recs, models.DNSRecord{Type: TypeMX, Value: strconv.Itoa(int(mx.Pref)) + " " + clean(mx.Host)})
			}
			return recs, err
		}},
		{TypeNS, func(ctx context.Context) ([]models.DNSRecord, error) {
			nss, err := r.LookupNS(ctx, host)
			recs := make([]models.DNSRecord, 0, len(nss))
			for _, ns := range nss {
				recs = append(recs, models.DNSRecord{Type: TypeNS, Value: clean(ns.Host)})
			}
			return recs, err
		}},
		{TypeTXT, func(ctx context.Context) ([]models.DNSRecord, error) {
			txts, err := r.LookupTXT(ctx, host)
			recs := make([]models.DNSRecord, 0, len(txts))
			for _, txt := range txts {
				recs = append(recs, models.DNSRecord{Type: TypeTXT, Value: clean(txt)})
			}
			return recs, err
		}},
	}

	// Forward queries run in parallel; results land in their own slot so the
	// output order is fixed.
	results := make([][]models.DNSRecord, len(forward))
	errs := make([]error, len(forward))
	var wg sync.WaitGroup
	for i, q := range forward {
		wg.Go(func() {
			qctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			recs, err := q.fn(qctx)
			results[i] = recs
			if err != nil && !isNotFound(err) {
				errs[i] = fmt.Errorf("%s %s: %w", q.typ, host, err)
			}
		})
	}
	wg.Wait()

	var out []models.DNSRecord
	var addrs []string
	for i, recs := range results {
		out = append(out, recs...)
		if forward[i].typ == TypeA || forward[i].typ == TypeAAAA {
			for _, rec := range recs {
				addrs = append(addrs, rec.Value)
			}
		}
	}

	// Reverse lookups for the addresses just found.
	for _, addr := range addrs[:min(len(addrs), MaxPTR)] {
		qctx, cancel := context.WithTimeout(ctx, timeout)
		names, err := r.LookupAddr(qctx, addr)
		cancel()
		if err != nil && !isNotFound(err) {
			errs = append(errs, fmt.Errorf("PTR %s: %w", addr, err))
		}
		for _, n := range names {
			out = append(out, models.DNSRecord{Type: TypePTR, Name: addr, Value: clean(n)})
		}
	}
	return out, errors.Join(errs...)
}

func lookupIP(ctx context.Context, r Resolver, network, typ, host string) ([]models.DNSRecord, error) {
	ips, err := r.LookupNetIP(ctx, network, host)
	recs := make([]models.DNSRecord, 0, len(ips))
	seen := map[netip.Addr]bool{}
	for _, ip := range ips {
		ip = ip.Unmap()
		// The resolver should only return the family asked for; be sure.
		if seen[ip] || (typ == TypeA) != ip.Is4() {
			continue
		}
		seen[ip] = true
		recs = append(recs, models.DNSRecord{Type: typ, Value: ip.String()})
	}
	return recs, err
}

// isNotFound reports whether err just means "no such name" or "no records
// of this type", which is an answer rather than a failure.
func isNotFound(err error) bool {
	var dnsErr *net.DNSError
	return errors.As(err, &dnsErr) && dnsErr.IsNotFound
}

// clean strips control characters from a record value (DNS data is
// controlled by whoever runs the zone) and caps its length.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	if len(s) > maxValue {
		s = strings.ToValidUTF8(s[:maxValue], "") + "..."
	}
	return s
}
