package orchestrator

import (
	"context"
	"net"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scanner"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// fakeProber returns preset states and records every call. onCall, if set,
// runs before each probe returns (used to cancel mid-run).
type fakeProber struct {
	mu     sync.Mutex
	open   map[int]bool
	closed map[int]bool
	calls  []string
	onCall func(n int)
}

func (f *fakeProber) Probe(ctx context.Context, t models.Target, port int) models.PortResult {
	f.mu.Lock()
	f.calls = append(f.calls, net.JoinHostPort(t.IP.String(), strconv.Itoa(port)))
	n := len(f.calls)
	f.mu.Unlock()
	if f.onCall != nil {
		f.onCall(n)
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

func targets(ips ...string) []models.Target {
	out := make([]models.Target, len(ips))
	for i, ip := range ips {
		out[i] = models.Target{Host: ip, IP: net.ParseIP(ip)}
	}
	return out
}

func TestRunProbesEveryPortInOrder(t *testing.T) {
	p := &fakeProber{open: map[int]bool{1: true}, closed: map[int]bool{2: true}}
	var progress []int
	res := Run(context.Background(), p, targets("10.0.0.1", "10.0.0.2"), []int{1, 2, 3},
		Options{Rate: 1000, Progress: func(done, total int) {
			if total != 6 {
				t.Errorf("progress total = %d, want 6", total)
			}
			progress = append(progress, done)
		}})

	want := []string{"10.0.0.1:1", "10.0.0.1:2", "10.0.0.1:3", "10.0.0.2:1", "10.0.0.2:2", "10.0.0.2:3"}
	if !slices.Equal(p.calls, want) {
		t.Errorf("probe order = %v, want %v", p.calls, want)
	}
	if len(res.Ports) != 6 || res.Interrupted {
		t.Errorf("got %d results, interrupted=%v; want 6, false", len(res.Ports), res.Interrupted)
	}
	if !slices.Equal(progress, []int{1, 2, 3, 4, 5, 6}) {
		t.Errorf("progress = %v", progress)
	}
	for _, h := range res.Hosts {
		if !h.Reachable || h.Open != 1 || h.Closed != 1 || h.Filtered != 1 {
			t.Errorf("host summary %+v, want reachable with 1/1/1", h)
		}
	}
}

func TestRunRespectsRate(t *testing.T) {
	p := &fakeProber{}
	start := time.Now()
	Run(context.Background(), p, targets("10.0.0.1"), []int{1, 2, 3, 4, 5, 6}, Options{Rate: 50})
	// 6 probes at 50/s: the first starts at once, the rest 20 ms apart.
	if elapsed := time.Since(start); elapsed < 100*time.Millisecond {
		t.Errorf("6 probes at 50/s took %s, want at least 100ms", elapsed)
	}
}

func TestRunStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	p := &fakeProber{onCall: func(n int) {
		if n == 3 {
			cancel() // Ctrl-C while the third probe is in flight
		}
	}}
	res := Run(ctx, p, targets("10.0.0.1"), []int{1, 2, 3, 4, 5}, Options{Rate: 1000})

	if !res.Interrupted {
		t.Error("Interrupted = false, want true")
	}
	if len(p.calls) != 3 {
		t.Errorf("made %d probes after cancel, want it to stop at 3", len(p.calls))
	}
	if len(res.Ports) != 2 {
		t.Errorf("kept %d results, want 2 (the cut-short probe is dropped)", len(res.Ports))
	}
}

func TestRunAlreadyCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	p := &fakeProber{}
	res := Run(ctx, p, targets("10.0.0.1"), []int{1, 2}, Options{Rate: 1000})
	if len(p.calls) != 0 || !res.Interrupted || len(res.Hosts) != 1 {
		t.Errorf("calls=%d interrupted=%v hosts=%d; want 0, true, 1", len(p.calls), res.Interrupted, len(res.Hosts))
	}
}

func TestSummarize(t *testing.T) {
	ts := targets("10.0.0.1", "10.0.0.2", "10.0.0.3")
	r := func(i, port int, state string) models.PortResult {
		return models.PortResult{Target: ts[i], Port: port, State: state}
	}
	hosts := Summarize(ts, []models.PortResult{
		r(0, 22, models.StateOpen), r(0, 23, models.StateFiltered),
		r(1, 22, models.StateClosed), // closed still means the host answered
		r(2, 22, models.StateFiltered), r(2, 80, models.StateFiltered),
	})
	want := []struct {
		reachable              bool
		open, closed, filtered int
	}{
		{true, 1, 0, 1},
		{true, 0, 1, 0},
		{false, 0, 0, 2},
	}
	for i, w := range want {
		h := hosts[i]
		if h.Reachable != w.reachable || h.Open != w.open || h.Closed != w.closed || h.Filtered != w.filtered {
			t.Errorf("host %s = %+v, want %+v", h.IP, h, w)
		}
	}
}
