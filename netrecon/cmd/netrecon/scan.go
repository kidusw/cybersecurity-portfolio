package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/config"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/orchestrator"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/reporter"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scanner"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scope"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

func newScanCmd(res scope.Resolver) *cobra.Command {
	cfg := config.Default()

	cmd := &cobra.Command{
		Use:   "scan --scope-file FILE --targets LIST [flags]",
		Short: "Scan targets inside the scope file",
		Example: `  netrecon scan --scope-file scope.yaml --targets 127.0.0.1 --ports 1-1024
  netrecon scan --scope-file scope.yaml --targets 172.28.0.0/24 --ports top100 -o report.json`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usageError{fmt.Errorf("unexpected argument %q; pass targets with --targets", args[0])}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runScan(cmd.Context(), &cfg, res, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}

	f := cmd.Flags()
	f.StringSliceVarP(&cfg.Targets, "targets", "t", nil, "hosts, IPs or CIDRs to scan, comma-separated or repeated")
	f.StringVarP(&cfg.PortSpec, "ports", "p", cfg.PortSpec, `ports: list "22,80,443", range "1-1024", "top100", or a mix`)
	f.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "per-connection timeout")
	f.IntVar(&cfg.Concurrency, "concurrency", cfg.Concurrency, "maximum simultaneous connections")
	f.IntVar(&cfg.Rate, "rate", cfg.Rate, "maximum new connections per second")
	f.StringVar(&cfg.ScopeFile, "scope-file", "", "YAML file listing the hosts and CIDRs you are authorized to scan (required)")
	f.StringVarP(&cfg.Output, "output", "o", "", `report file ("-" or empty for stdout)`)
	f.StringVar(&cfg.Format, "format", cfg.Format, `report format: "json" or "html"`)
	f.BoolVar(&cfg.All, "all", false, "list closed and filtered ports in the report, not just open ones")
	f.SortFlags = false
	return cmd
}

func runScan(ctx context.Context, cfg *config.Config, res scope.Resolver, stdout, stderr io.Writer) error {
	if err := cfg.Validate(); err != nil {
		return usageError{err}
	}
	if cfg.Format == config.FormatHTML {
		return usageError{errors.New("HTML reports arrive in milestone 6; use --format json for now")}
	}
	sc, err := scope.Load(cfg.ScopeFile)
	if err != nil {
		return usageError{err}
	}
	targets, err := sc.Authorize(ctx, res, cfg.Targets)
	if err != nil {
		return err
	}

	// Open the report file before scanning so a bad path fails fast.
	out := stdout
	if cfg.Output != "" && cfg.Output != "-" {
		f, err := os.OpenFile(cfg.Output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // the user chooses where their report goes
		if err != nil {
			return fmt.Errorf("open report file: %w", err)
		}
		defer func() { _ = f.Close() }()
		out = f
	}

	total := len(targets) * len(cfg.Ports)
	estimate := time.Duration(total) * time.Second / time.Duration(cfg.Rate)
	_, _ = fmt.Fprintf(stderr, "Scanning %d host(s) x %d port(s) = %d probes, %d at a time, at up to %d/s (at least %s)...\n",
		len(targets), len(cfg.Ports), total, cfg.Concurrency, cfg.Rate, estimate.Round(time.Second))

	report := models.ScanReport{
		SchemaVersion: models.SchemaVersion,
		Tool:          "netrecon",
		Version:       version,
		StartedAt:     time.Now().UTC(),
		Scope:         sc.Entries(),
		Ports:         cfg.PortSpec,
	}
	opts := orchestrator.Options{
		Concurrency: cfg.Concurrency,
		Rate:        cfg.Rate,
		// Keep only open ports unless --all, so memory stays flat on big
		// scans; closed and filtered ports are still counted per host.
		Keep: func(r models.PortResult) bool { return cfg.All || r.State == models.StateOpen },
	}
	progress := newProgressPrinter(stderr)
	if progress != nil {
		opts.Progress = progress.update
	}
	result := orchestrator.Run(ctx, scanner.TCPProber{Timeout: cfg.Timeout}, targets, cfg.Ports, opts)
	if progress != nil {
		progress.finish()
	}
	report.FinishedAt = time.Now().UTC()
	report.Interrupted = result.Interrupted
	report.Hosts = result.Hosts
	report.Results = result.Ports

	printSummary(stderr, report, result)
	if err := reporter.WriteJSON(out, report); err != nil {
		return err
	}
	if out != stdout {
		_, _ = fmt.Fprintf(stderr, "Report written to %s\n", cfg.Output)
	}
	if result.Interrupted {
		return fmt.Errorf("scan interrupted after %d of %d probes; partial report written: %w",
			result.Completed, result.Total, context.Canceled)
	}
	return nil
}

func printSummary(w io.Writer, rep models.ScanReport, res orchestrator.Result) {
	var reachable, open, closed, filtered int
	for _, h := range res.Hosts {
		if h.Reachable {
			reachable++
		}
		open += h.Open
		closed += h.Closed
		filtered += h.Filtered
	}
	elapsed := rep.FinishedAt.Sub(rep.StartedAt).Round(100 * time.Millisecond)
	_, _ = fmt.Fprintf(w, "Done in %s: %d of %d host(s) reachable; %d open, %d closed, %d filtered\n",
		elapsed, reachable, len(res.Hosts), open, closed, filtered)

	openByHost := map[string][]string{}
	for _, r := range res.Ports {
		if r.State == models.StateOpen {
			key := r.IP.String()
			openByHost[key] = append(openByHost[key], strconv.Itoa(r.Port))
		}
	}
	for _, h := range res.Hosts {
		if ports := openByHost[h.IP.String()]; len(ports) > 0 {
			_, _ = fmt.Fprintf(w, "  %s  open: %s\n", h.Target, strings.Join(ports, ", "))
		}
	}
}
