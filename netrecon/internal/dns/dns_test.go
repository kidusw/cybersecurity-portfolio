package dns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// fakeResolver answers from maps. Names it does not know get a "no such
// host" error, exactly like the real resolver, so no test touches real DNS.
type fakeResolver struct {
	ips   map[string][]string
	mx    map[string][]*net.MX
	ns    map[string][]*net.NS
	txt   map[string][]string
	ptr   map[string][]string
	fail  map[string]error // per "TYPE name" error to return instead
	delay time.Duration    // per lookup, honouring ctx

	mu    sync.Mutex
	calls []string
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeResolver) call(ctx context.Context, typ, name string) error {
	f.mu.Lock()
	f.calls = append(f.calls, typ+" "+name)
	f.mu.Unlock()
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return &net.DNSError{Err: "i/o timeout", Name: name, IsTimeout: true}
		}
	}
	return f.fail[typ+" "+name]
}

func (f *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if err := f.call(ctx, network, host); err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, s := range f.ips[host] {
		a := netip.MustParseAddr(s)
		if (network == "ip4") == a.Unmap().Is4() {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, notFound(host)
	}
	return out, nil
}

func (f *fakeResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if err := f.call(ctx, "MX", name); err != nil {
		return nil, err
	}
	if v, ok := f.mx[name]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeResolver) LookupNS(ctx context.Context, name string) ([]*net.NS, error) {
	if err := f.call(ctx, "NS", name); err != nil {
		return nil, err
	}
	if v, ok := f.ns[name]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if err := f.call(ctx, "TXT", name); err != nil {
		return nil, err
	}
	if v, ok := f.txt[name]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	if err := f.call(ctx, "PTR", addr); err != nil {
		return nil, err
	}
	if v, ok := f.ptr[addr]; ok {
		return v, nil
	}
	return nil, notFound(addr)
}

var _ Resolver = (*net.Resolver)(nil) // the real resolver fits the interface

func lab() *fakeResolver {
	return &fakeResolver{
		ips: map[string][]string{
			"web.lab.test":  {"192.0.2.10", "192.0.2.11", "2001:db8::10", "::ffff:192.0.2.10"},
			"bare.lab.test": {"192.0.2.20"},
		},
		mx:  map[string][]*net.MX{"web.lab.test": {{Host: "mail.lab.test.", Pref: 10}}},
		ns:  map[string][]*net.NS{"web.lab.test": {{Host: "ns1.lab.test."}, {Host: "ns2.lab.test."}}},
		txt: map[string][]string{"web.lab.test": {"v=spf1 -all", "evil\x1b[2J\x07text"}},
		ptr: map[string][]string{"192.0.2.10": {"web.lab.test."}, "2001:db8::10": {"web6.lab.test."}},
	}
}

func TestLookup(t *testing.T) {
	tests := []struct {
		name string
		host string
		want []models.DNSRecord
	}{
		{
			name: "every record type",
			host: "web.lab.test",
			want: []models.DNSRecord{
				{Type: "A", Value: "192.0.2.10"},
				{Type: "A", Value: "192.0.2.11"},
				{Type: "AAAA", Value: "2001:db8::10"},
				{Type: "MX", Value: "10 mail.lab.test."},
				{Type: "NS", Value: "ns1.lab.test."},
				{Type: "NS", Value: "ns2.lab.test."},
				{Type: "TXT", Value: "v=spf1 -all"},
				{Type: "TXT", Value: "evil[2Jtext"}, // control characters stripped
				{Type: "PTR", Name: "192.0.2.10", Value: "web.lab.test."},
				{Type: "PTR", Name: "2001:db8::10", Value: "web6.lab.test."},
			},
		},
		{
			name: "only an A record",
			host: "bare.lab.test",
			want: []models.DNSRecord{{Type: "A", Value: "192.0.2.20"}},
		},
		{
			name: "name does not exist",
			host: "nope.lab.test",
			want: nil,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Lookup(context.Background(), lab(), tc.host, time.Second)
			if err != nil {
				t.Errorf("Lookup error = %v, want nil (not found is not an error)", err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("Lookup =\n%v\nwant\n%v", got, tc.want)
			}
		})
	}
}

func TestLookupErrorsKeepPartialAnswers(t *testing.T) {
	r := lab()
	r.fail = map[string]error{
		"MX web.lab.test": &net.DNSError{Err: "server misbehaving", Name: "web.lab.test", IsTemporary: true},
		"PTR 192.0.2.11":  errors.New("boom"),
	}
	got, err := Lookup(context.Background(), r, "web.lab.test", time.Second)
	if err == nil || !strings.Contains(err.Error(), "MX web.lab.test") || !strings.Contains(err.Error(), "PTR 192.0.2.11") {
		t.Errorf("error = %v, want MX and PTR failures named", err)
	}
	if !slices.Contains(got, models.DNSRecord{Type: "A", Value: "192.0.2.10"}) {
		t.Errorf("A records lost when MX failed: %v", got)
	}
}

func TestLookupTimeout(t *testing.T) {
	r := lab()
	r.delay = time.Hour
	start := time.Now()
	_, err := Lookup(context.Background(), r, "web.lab.test", 50*time.Millisecond)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Lookup took %s with a 50ms timeout", elapsed)
	}
	if err == nil {
		t.Error("want timeout errors, got nil")
	}
}

func TestLookupCapsPTR(t *testing.T) {
	r := &fakeResolver{ips: map[string][]string{}}
	for i := range 20 {
		r.ips["many.lab.test"] = append(r.ips["many.lab.test"], netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}).String())
	}
	if _, err := Lookup(context.Background(), r, "many.lab.test", time.Second); err != nil {
		t.Fatal(err)
	}
	ptr := 0
	for _, c := range r.calls {
		if strings.HasPrefix(c, "PTR ") {
			ptr++
		}
	}
	if ptr != MaxPTR {
		t.Errorf("made %d PTR lookups, want at most %d", ptr, MaxPTR)
	}
}
