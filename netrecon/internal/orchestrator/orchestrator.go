// Package orchestrator turns targets and ports into probes, paces them,
// handles cancellation and collects the results.
//
// Milestone 2 runs probes one at a time; milestone 3 replaces the loop with a
// worker pool and a token-bucket rate limiter without changing Run's contract.
package orchestrator

import (
	"context"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scanner"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// Options controls a run.
type Options struct {
	// Rate is the maximum number of new connections per second (> 0).
	Rate int
	// Progress, if set, is called after every completed probe.
	Progress func(done, total int)
}

// Result is everything a run produced.
type Result struct {
	Ports       []models.PortResult  // every completed probe, in scan order
	Hosts       []models.HostSummary // one per target, in target order
	Interrupted bool                 // ctx was cancelled before every probe ran
}

// Run probes every port on every target. When ctx is cancelled it stops
// starting new probes, drops the probe that was cut short, and returns what
// it has with Interrupted set.
func Run(ctx context.Context, p scanner.Prober, targets []models.Target, ports []int, opts Options) Result {
	total := len(targets) * len(ports)
	res := Result{Ports: make([]models.PortResult, 0, total)}

	interval := time.Second / time.Duration(max(opts.Rate, 1))
	next := time.Now()
	done := 0

scan:
	for _, t := range targets {
		for _, port := range ports {
			if !waitUntil(ctx, next) {
				break scan
			}
			next = next.Add(interval)
			if now := time.Now(); next.Before(now) {
				// Don't let a slow probe build up a burst of catch-up probes.
				next = now
			}

			r := p.Probe(ctx, t, port)
			if r.Reason == scanner.ReasonCancelled || ctx.Err() != nil {
				break scan
			}
			res.Ports = append(res.Ports, r)
			done++
			if opts.Progress != nil {
				opts.Progress(done, total)
			}
		}
	}

	res.Interrupted = done < total
	res.Hosts = Summarize(targets, res.Ports)
	return res
}

// waitUntil sleeps until t or until ctx is done, and reports whether the
// caller should continue.
func waitUntil(ctx context.Context, t time.Time) bool {
	if ctx.Err() != nil {
		return false
	}
	d := time.Until(t)
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// Summarize counts states per target. A target is reachable if any of its
// ports was open or closed, since either means the host replied.
func Summarize(targets []models.Target, results []models.PortResult) []models.HostSummary {
	index := make(map[string]int, len(targets))
	hosts := make([]models.HostSummary, len(targets))
	for i, t := range targets {
		hosts[i] = models.HostSummary{Target: t}
		index[t.IP.String()] = i
	}
	for _, r := range results {
		i, ok := index[r.IP.String()]
		if !ok {
			continue
		}
		h := &hosts[i]
		switch r.State {
		case models.StateOpen:
			h.Open++
		case models.StateClosed:
			h.Closed++
		default:
			h.Filtered++
		}
		h.Reachable = h.Open+h.Closed > 0
	}
	return hosts
}
