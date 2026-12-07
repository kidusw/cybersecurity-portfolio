package orchestrator

import (
	"context"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scanner"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// fakeProber returns preset states, records every call and tracks how many
// probes are in flight at once. delay simulates network time.
type fakeProber struct {
	open, closed map[int]bool
	delay        time.Duration

	mu          sync.Mutex
	calls       []string
	inFlight    atomic.Int32
	maxInFlight atomic.Int32
	onCall      func(n int)
}

func (f *fakeProber) Probe(ctx context.Context, t models.Target, port int) models.PortResult {
	n := f.inFlight.Add(1)
	defer f.inFlight.Add(-1)
	for {
		m := f.maxInFlight.Load()
		if n <= m || f.maxInFlight.CompareAndSwap(m, n) {
			break
		}
	}

	f.mu.Lock()
	f.calls = append(f.calls, net.JoinHostPort(t.IP.String(), strconv.Itoa(port)))
	count := len(f.calls)
	f.mu.Unlock()
	if f.onCall != nil {
		f.onCall(count)
	}
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
		}
	}

	r := models.PortResult{Target: t, Port: port, State: models.StateFiltered, Reason: scanner.ReasonTimeout}
	switch {
	case ctx.Err() != nil:
		r.Reason = scanner.ReasonCancelled
	case f.open[port]:
		r.State, r.Reason = models.StateOpen, scanner.ReasonSynAck
	case f.closed[port]:
		r.State, r.Reason = models.StateClosed, scanner.ReasonRefused
	}
	return r
}

func (f *fakeProber) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func targets(ips ...string) []models.Target {
	out := make([]models.Target, len(ips))
	for i, ip := range ips {
		out[i] = models.Target{Host: ip, IP: net.ParseIP(ip)}
	}
	return out
}

func portRange(lo, hi int) []int {
	var ps []int
	for p := lo; p <= hi; p++ {
		ps = append(ps, p)
	}
	return ps
}

func TestRunSingleWorkerOrder(t *testing.T) {
	p := &fakeProber{open: map[int]bool{1: true}, closed: map[int]bool{2: true}}
	res := Run(context.Background(), p, targets("10.0.0.1", "10.0.0.2"), []int{1, 2, 3},
		Options{Concurrency: 1, Rate: 1000})

	want := []string{"10.0.0.1:1", "10.0.0.1:2", "10.0.0.1:3", "10.0.0.2:1", "10.0.0.2:2", "10.0.0.2:3"}
	if !slices.Equal(p.calls, want) {
		t.Errorf("probe order = %v, want %v", p.calls, want)
	}
	if res.Completed != 6 || res.Total != 6 || res.Interrupted {
		t.Errorf("completed=%d total=%d interrupted=%v; want 6, 6, false", res.Completed, res.Total, res.Interrupted)
	}
	for _, h := range res.Hosts {
		if !h.Reachable || h.Open != 1 || h.Closed != 1 || h.Filtered != 1 {
			t.Errorf("host summary %+v, want reachable with 1/1/1", h)
		}
	}
}

func TestRunManyWorkers(t *testing.T) {
	p := &fakeProber{open: map[int]bool{5: true, 50: true}, delay: 20 * time.Millisecond}
	ts := targets("10.0.0.1", "10.0.0.2", "10.0.0.3")
	var progress []Progress
	res := Run(context.Background(), p, ts, portRange(1, 60), Options{
		Concurrency: 8,
		Rate:        1000,
		Keep:        func(r models.PortResult) bool { return r.State == models.StateOpen },
		Progress:    func(pr Progress) { progress = append(progress, pr) },
	})

	if got := p.callCount(); got != 180 {
		t.Errorf("made %d probes, want 180", got)
	}
	if m := p.maxInFlight.Load(); m > 8 {
		t.Errorf("max in flight = %d, want at most 8", m)
	} else if m < 2 {
		t.Errorf("max in flight = %d; probes did not run in parallel", m)
	}

	// Kept results: only open ports, sorted by target order then port.
	var got []string
	for _, r := range res.Ports {
		got = append(got, net.JoinHostPort(r.IP.String(), strconv.Itoa(r.Port)))
	}
	want := []string{"10.0.0.1:5", "10.0.0.1:50", "10.0.0.2:5", "10.0.0.2:50", "10.0.0.3:5", "10.0.0.3:50"}
	if !slices.Equal(got, want) {
		t.Errorf("kept results = %v, want %v", got, want)
	}
	// Every result is still counted.
	for _, h := range res.Hosts {
		if h.Open != 2 || h.Filtered != 58 || !h.Reachable {
			t.Errorf("host %s: open=%d filtered=%d reachable=%v, want 2, 58, true", h.IP, h.Open, h.Filtered, h.Reachable)
		}
	}
	if len(progress) != 180 || progress[179] != (Progress{Done: 180, Total: 180, Open: 6}) {
		t.Errorf("last progress = %+v (of %d calls)", progress[len(progress)-1], len(progress))
	}
}

func TestRunRespectsRateAcrossWorkers(t *testing.T) {
	p := &fakeProber{}
	start := time.Now()
	// 11 probes at 100/s with burst 1: the first is immediate, then 10ms apart,
	// however many workers there are.
	Run(context.Background(), p, targets("10.0.0.1"), portRange(1, 11), Options{Concurrency: 50, Rate: 100})
	if elapsed := time.Since(start); elapsed < 90*time.Millisecond {
		t.Errorf("11 probes at 100/s with 50 workers took %s, want at least ~100ms", elapsed)
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &fakeProber{delay: 50 * time.Millisecond, onCall: func(n int) {
		if n == 20 {
			cancel() // Ctrl-C while probes are in flight
		}
	}}

	done := make(chan Result)
	go func() {
		done <- Run(ctx, p, targets("10.0.0.1", "10.0.0.2"), portRange(1, 1000), Options{Concurrency: 10, Rate: 1000})
	}()
	var res Result
	select {
	case res = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel (workers stuck?)")
	}

	if !res.Interrupted {
		t.Error("Interrupted = false, want true")
	}
	if calls := p.callCount(); calls > 40 {
		t.Errorf("made %d probes; it should stop soon after the 20th", calls)
	}
	if res.Completed >= res.Total || len(res.Ports) != res.Completed {
		t.Errorf("completed=%d kept=%d total=%d", res.Completed, len(res.Ports), res.Total)
	}
	for _, r := range res.Ports {
		if r.Reason == scanner.ReasonCancelled {
			t.Fatalf("cut-short probe was kept: %+v", r)
		}
	}
}

func TestRunAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &fakeProber{}
	res := Run(ctx, p, targets("10.0.0.1"), []int{1, 2}, Options{Concurrency: 4, Rate: 1000})
	if p.callCount() != 0 || !res.Interrupted || len(res.Hosts) != 1 || res.Completed != 0 {
		t.Errorf("calls=%d interrupted=%v hosts=%d completed=%d", p.callCount(), res.Interrupted, len(res.Hosts), res.Completed)
	}
}

func TestRunNoTargets(t *testing.T) {
	res := Run(context.Background(), &fakeProber{}, nil, []int{80}, Options{Concurrency: 4, Rate: 10})
	if res.Total != 0 || res.Interrupted || len(res.Ports) != 0 {
		t.Errorf("unexpected result %+v", res)
	}
}

// TestRunLocalhost1To1024 is the milestone 3 "done when" check: a real scan
// of ports 1-1024 on loopback with the real prober finishes, finds a port we
// opened, and runs clean under -race.
func TestRunLocalhost1To1024(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping 1024-port loopback scan in -short mode")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	mine := ln.Addr().(*net.TCPAddr).Port
	ports := append(portRange(1, 1024), mine)

	res := Run(context.Background(), scanner.TCPProber{Timeout: 2 * time.Second},
		targets("127.0.0.1"), ports, Options{Concurrency: 100, Rate: 1000})

	if res.Interrupted || res.Completed != len(ports) {
		t.Fatalf("completed %d of %d (interrupted=%v)", res.Completed, len(ports), res.Interrupted)
	}
	h := res.Hosts[0]
	if !h.Reachable || h.Open+h.Closed+h.Filtered != len(ports) {
		t.Errorf("host summary %+v does not add up to %d", h, len(ports))
	}
	found := false
	for _, r := range res.Ports {
		if r.Port == mine {
			found = r.State == models.StateOpen
		}
	}
	if !found {
		t.Errorf("our listener on port %d was not reported open", mine)
	}
}

// fakeIdentifier names every port "svc-<port>" and records what it was asked.
type fakeIdentifier struct {
	mu    sync.Mutex
	ports []int
}

func (f *fakeIdentifier) Identify(_ context.Context, _ models.Target, port int) *models.Service {
	f.mu.Lock()
	f.ports = append(f.ports, port)
	f.mu.Unlock()
	return &models.Service{Name: "svc-" + strconv.Itoa(port), Confidence: models.ConfidenceHigh}
}

func TestRunIdentifiesOnlyOpenPorts(t *testing.T) {
	p := &fakeProber{open: map[int]bool{2: true, 4: true}, closed: map[int]bool{3: true}}
	id := &fakeIdentifier{}
	res := Run(context.Background(), p, targets("10.0.0.1"), portRange(1, 5),
		Options{Concurrency: 3, Rate: 1000, Identifier: id})

	slices.Sort(id.ports)
	if !slices.Equal(id.ports, []int{2, 4}) {
		t.Errorf("identified ports %v, want [2 4]", id.ports)
	}
	for _, r := range res.Ports {
		switch {
		case r.State == models.StateOpen && (r.Service == nil || r.Service.Name != "svc-"+strconv.Itoa(r.Port)):
			t.Errorf("open port %d has service %+v", r.Port, r.Service)
		case r.State != models.StateOpen && r.Service != nil:
			t.Errorf("%s port %d has a service: %+v", r.State, r.Port, r.Service)
		}
	}
}

func TestRunIdentifyCountsAgainstRate(t *testing.T) {
	p := &fakeProber{open: map[int]bool{1: true, 2: true, 3: true, 4: true, 5: true, 6: true}}
	start := time.Now()
	// 6 probes + 6 identifications = 12 limiter waits at 100/s: ~110ms.
	Run(context.Background(), p, targets("10.0.0.1"), portRange(1, 6),
		Options{Concurrency: 50, Rate: 100, Identifier: &fakeIdentifier{}})
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("6 open ports at 100/s took %s; identification dials must share the rate limit", elapsed)
	}
}

func TestRunNoIdentifier(t *testing.T) {
	p := &fakeProber{open: map[int]bool{1: true}}
	res := Run(context.Background(), p, targets("10.0.0.1"), []int{1}, Options{Concurrency: 1, Rate: 1000})
	if len(res.Ports) != 1 || res.Ports[0].Service != nil {
		t.Errorf("results = %+v, want port 1 open with no service", res.Ports)
	}
}

// fakeTLS treats ports 1 and 3 as TLS, returning two findings per port and
// a refined service.
type fakeTLS struct {
	mu        sync.Mutex
	inspected []int
}

func (f *fakeTLS) Candidate(port int, _ *models.Service) bool {
	return port == 1 || port == 3 || port == 4
}

func (f *fakeTLS) Inspect(_ context.Context, t models.Target, port int, svc *models.Service) (*models.TLSInfo, *models.Service, []models.Finding) {
	f.mu.Lock()
	f.inspected = append(f.inspected, port)
	f.mu.Unlock()
	if svc == nil || !strings.HasPrefix(svc.Name, "svc-") {
		panic("Inspect did not receive the identified service")
	}
	return &models.TLSInfo{Version: "TLS 1.3"},
		&models.Service{Name: "tls-" + svc.Name, Confidence: models.ConfidenceHigh},
		[]models.Finding{
			{ID: "B", Target: t.String(), Port: port},
			{ID: "A", Target: t.String(), Port: port},
		}
}

func TestRunInspectsTLS(t *testing.T) {
	p := &fakeProber{open: map[int]bool{1: true, 2: true, 3: true}, closed: map[int]bool{4: true}}
	insp := &fakeTLS{}
	res := Run(context.Background(), p, targets("10.0.0.2", "10.0.0.1"), portRange(1, 4),
		Options{Concurrency: 4, Rate: 1000, Identifier: &fakeIdentifier{}, TLS: insp})

	slices.Sort(insp.inspected)
	if !slices.Equal(insp.inspected, []int{1, 1, 3, 3}) {
		t.Errorf("inspected ports %v, want 1 and 3 on each host (open candidates only)", insp.inspected)
	}
	for _, r := range res.Ports {
		isTLS := r.Port == 1 || r.Port == 3
		if isTLS != (r.TLS != nil) {
			t.Errorf("port %d: TLS = %+v", r.Port, r.TLS)
		}
		if isTLS && r.Service.Name != "tls-svc-"+strconv.Itoa(r.Port) {
			t.Errorf("port %d: service = %+v, want the refined one", r.Port, r.Service)
		}
	}
	var got []string
	for _, f := range res.Findings {
		got = append(got, f.Target+":"+strconv.Itoa(f.Port)+":"+f.ID)
	}
	want := []string{
		"10.0.0.2:1:A", "10.0.0.2:1:B", "10.0.0.2:3:A", "10.0.0.2:3:B",
		"10.0.0.1:1:A", "10.0.0.1:1:B", "10.0.0.1:3:A", "10.0.0.1:3:B",
	}
	if !slices.Equal(got, want) {
		t.Errorf("findings = %v, want %v (target order, port, ID)", got, want)
	}
}
