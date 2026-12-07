// Package orchestrator turns targets and ports into probe jobs, runs them on
// a fixed pool of workers behind a shared rate limiter, handles cancellation
// and collects the results.
//
//	producer ──jobs──► N workers ──results──► collector (this goroutine)
//	                     │
//	                     └─ limiter.Wait(ctx) before every dial
//
// When Options.Identifier is set, a worker that finds a port open waits for
// the limiter once more and then identifies the service on it, so service
// detection shares the same rate and concurrency limits as the scan.
//
// Only the collector touches the result slice and host summaries, so no
// locks are needed and the race detector stays quiet.
package orchestrator

import (
	"context"
	"slices"
	"sync"

	"golang.org/x/time/rate"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scanner"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// Identifier names the service on an open port. service.Identifier
// satisfies it.
type Identifier interface {
	Identify(ctx context.Context, t models.Target, port int) *models.Service
}

// Options controls a run.
type Options struct {
	// Concurrency is the number of workers, and so the most connections in
	// flight at once (default 1).
	Concurrency int
	// Rate is the maximum number of new connections per second across all
	// workers (default 1).
	Rate int
	// Identifier, if set, is asked about every open port. Nil skips service
	// detection.
	Identifier Identifier
	// Keep decides which results are stored in Result.Ports. Every result is
	// still counted in Result.Hosts. Nil keeps everything. Use it to keep
	// memory flat on big scans where most ports are closed.
	Keep func(models.PortResult) bool
	// Progress, if set, is called from the collecting goroutine after every
	// completed probe. It must be quick.
	Progress func(p Progress)
}

// Progress is a snapshot passed to Options.Progress.
type Progress struct {
	Done, Total, Open int
}

// Result is everything a run produced.
type Result struct {
	Ports       []models.PortResult  // kept results, sorted by target order then port
	Hosts       []models.HostSummary // one per target, in target order
	Completed   int                  // probes that finished (kept or not)
	Total       int                  // probes planned
	Interrupted bool                 // ctx was cancelled before every probe ran
}

type job struct {
	target int // index into targets
	port   int
}

type outcome struct {
	target int
	result models.PortResult
}

// Run probes every port on every target. When ctx is cancelled it stops
// handing out jobs, drops probes that were cut short, waits for every worker
// to exit, and returns what it has with Interrupted set.
func Run(ctx context.Context, p scanner.Prober, targets []models.Target, ports []int, opts Options) Result {
	workers := max(opts.Concurrency, 1)
	limiter := rate.NewLimiter(rate.Limit(max(opts.Rate, 1)), 1)

	res := Result{
		Total: len(targets) * len(ports),
		Hosts: make([]models.HostSummary, len(targets)),
	}
	for i, t := range targets {
		res.Hosts[i] = models.HostSummary{Target: t}
	}

	jobs := make(chan job)
	outcomes := make(chan outcome, workers)

	// Producer: stops early if ctx is cancelled.
	go func() {
		defer close(jobs)
		for ti := range targets {
			for _, port := range ports {
				select {
				case jobs <- job{target: ti, port: port}:
				case <-ctx.Done():
					return
				}
			}
		}
	}()

	// Workers.
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for j := range jobs {
				if err := limiter.Wait(ctx); err != nil {
					continue // cancelled: drain remaining jobs without probing
				}
				r := p.Probe(ctx, targets[j.target], j.port)
				if r.Reason == scanner.ReasonCancelled {
					continue
				}
				// The identification dial counts against the rate too. If
				// the run is cancelled here the port is still reported open,
				// just without a service.
				if opts.Identifier != nil && r.State == models.StateOpen && limiter.Wait(ctx) == nil {
					r.Service = opts.Identifier.Identify(ctx, targets[j.target], j.port)
				}
				outcomes <- outcome{target: j.target, result: r}
			}
		})
	}
	go func() {
		wg.Wait()
		close(outcomes)
	}()

	// Collector.
	var kept []outcome
	open := 0
	for o := range outcomes {
		h := &res.Hosts[o.target]
		switch o.result.State {
		case models.StateOpen:
			h.Open++
			open++
		case models.StateClosed:
			h.Closed++
		default:
			h.Filtered++
		}
		h.Reachable = h.Open+h.Closed > 0
		res.Completed++
		if opts.Keep == nil || opts.Keep(o.result) {
			kept = append(kept, o)
		}
		if opts.Progress != nil {
			opts.Progress(Progress{Done: res.Completed, Total: res.Total, Open: open})
		}
	}

	// Workers finish in any order; sort for a stable, readable report.
	slices.SortFunc(kept, func(a, b outcome) int {
		if a.target != b.target {
			return a.target - b.target
		}
		return a.result.Port - b.result.Port
	})
	res.Ports = make([]models.PortResult, len(kept))
	for i, o := range kept {
		res.Ports[i] = o.result
	}
	res.Interrupted = res.Completed < res.Total
	return res
}
