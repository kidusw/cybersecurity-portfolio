package scan

import (
	"context"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// HistoryOptions control a history scan.
type HistoryOptions struct {
	Source  source.HistoryOptions
	Workers int // 0 means one per CPU
}

// History scans the lines added by each commit reachable from the chosen
// refs. A secret added to the same file by several commits is one finding,
// reported at the earliest commit (oldest first, parents before children),
// with Commits counting every commit that added it.
func History(ctx context.Context, dir string, det *detect.Detector, opts HistoryOptions) (Result, error) {
	start := time.Now()
	res := Result{Root: dir}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	type found struct {
		seq int
		fs  []models.Finding
	}
	jobs := make(chan source.Change, workers)
	results := make(chan found, workers)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ch := range jobs {
				var fs []models.Finding
				for _, c := range ch.Chunks {
					for _, f := range det.ScanAt(ch.Path, c.Text, c.StartLine) {
						f.Commit = ch.Commit
						fs = append(fs, f)
					}
				}
				if len(fs) > 0 {
					results <- found{ch.Seq, fs}
				}
			}
		}()
	}
	var all []found
	collected := make(chan struct{})
	go func() {
		defer close(collected)
		for r := range results {
			all = append(all, r)
		}
	}()
	stats, err := source.History(ctx, dir, opts.Source, func(ch source.Change) error {
		select {
		case jobs <- ch:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	})
	close(jobs)
	wg.Wait()
	close(results)
	<-collected
	res.Stats = stats
	if err != nil {
		return res, err
	}

	// Oldest commit first; within a commit, by position.
	slices.SortStableFunc(all, func(a, b found) int { return a.seq - b.seq })
	var ordered []models.Finding
	for _, r := range all {
		detect.SortFindings(r.fs)
		ordered = append(ordered, r.fs...)
	}
	first := map[string]int{}      // key -> index in kept
	counted := map[string]string{} // key -> last commit counted, so one commit counts once
	var kept []models.Finding
	for _, f := range ordered {
		// Reported and allowed copies are de-duplicated apart. Filters and
		// the config judge a value the same way in every commit, but an
		// inline allow comment belongs to one committed line: a secret
		// first added with one and later without must still be reported.
		key := f.Key
		if f.AllowedBy != "" || f.FilteredBy != "" {
			key = "allowed\x00" + key
		}
		sha := ""
		if f.Commit != nil {
			sha = f.Commit.SHA
		}
		i, seen := first[key]
		if !seen {
			if f.Commit != nil {
				f.Commits = 1
			}
			first[key] = len(kept)
			counted[key] = sha
			kept = append(kept, f)
			continue
		}
		if f.Commit != nil && counted[key] != sha {
			kept[i].Commits++
			counted[key] = sha
		}
	}
	for _, f := range kept {
		if f.AllowedBy != "" || f.FilteredBy != "" {
			res.Allowed = append(res.Allowed, f)
		} else {
			res.Findings = append(res.Findings, f)
		}
	}
	detect.SortFindings(res.Findings)
	detect.SortFindings(res.Allowed)
	res.Duration = time.Since(start)
	return res, nil
}
