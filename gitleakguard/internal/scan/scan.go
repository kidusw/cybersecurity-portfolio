// Package scan ties sources to detection: it walks a tree, reads and
// decodes files in parallel, runs the detector and collects the results.
package scan

import (
	"context"
	"runtime"
	"sync"
	"time"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// Options control a directory scan.
type Options struct {
	Source  source.Options
	Workers int // 0 means one per CPU
}

// Result is what a scan found.
type Result struct {
	Root     string           `json:"root"`
	Findings []models.Finding `json:"findings"`
	Allowed  []models.Finding `json:"allowed"` // findings allowed (config, inline comment) or filtered as not secrets
	Stats    source.Stats     `json:"stats"`
	Duration time.Duration    `json:"duration_ns"`
}

// Dir scans the files under root (or the single file root).
func Dir(ctx context.Context, root string, det *detect.Detector, opts Options) (Result, error) {
	start := time.Now()
	files, stats, err := source.Walk(ctx, root, opts.Source)
	res := Result{Root: root, Stats: stats}
	if err != nil {
		return res, err
	}
	workers := opts.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
	}
	type outcome struct {
		findings []models.Finding
		skip     string
		err      error
		size     int64
	}
	jobs := make(chan source.File)
	results := make(chan outcome)
	var wg sync.WaitGroup
	for range min(workers, max(len(files), 1)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for f := range jobs {
				text, skip, err := source.Read(f)
				o := outcome{skip: skip, err: err, size: f.Size}
				if skip == "" && err == nil {
					o.findings = det.Scan(f.Path, text)
				}
				results <- o
			}
		}()
	}
	go func() {
		defer close(jobs)
		for _, f := range files {
			select {
			case jobs <- f:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() {
		wg.Wait()
		close(results)
	}()
	for o := range results {
		switch {
		case o.err != nil:
			res.Stats.Warnings = append(res.Stats.Warnings, o.err.Error())
			fallthrough
		case o.skip != "":
			res.Stats.Files--
			res.Stats.Bytes -= o.size
			res.Stats.Skip(o.skip)
		default:
			for _, f := range o.findings {
				if f.AllowedBy != "" || f.FilteredBy != "" {
					res.Allowed = append(res.Allowed, f)
				} else {
					res.Findings = append(res.Findings, f)
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return res, err
	}
	detect.SortFindings(res.Findings)
	detect.SortFindings(res.Allowed)
	res.Duration = time.Since(start)
	return res, nil
}
