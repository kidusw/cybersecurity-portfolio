package main

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/config"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scope"
)

func newScanCmd(res scope.Resolver) *cobra.Command {
	cfg := config.Default()

	cmd := &cobra.Command{
		Use:   "scan --scope-file FILE --targets LIST [flags]",
		Short: "Scan targets inside the scope file",
		Example: `  netrecon scan --scope-file scope.yaml --targets 127.0.0.1 --ports 1-1024
  netrecon scan --scope-file scope.yaml --targets 172.28.0.0/24 --ports top100 -o report.html --format html`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 0 {
				return usageError{fmt.Errorf("unexpected argument %q; pass targets with --targets", args[0])}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := cfg.Validate(); err != nil {
				return usageError{err}
			}
			sc, err := scope.Load(cfg.ScopeFile)
			if err != nil {
				return usageError{err}
			}
			targets, err := sc.Authorize(cmd.Context(), res, cfg.Targets)
			if err != nil {
				return err
			}

			// The TCP scanner arrives in milestone 2. Until then, report what
			// would be scanned so the CLI, config and scope checks can be used.
			out := cmd.ErrOrStderr()
			_, _ = fmt.Fprintf(out, "Scope check passed: %d target(s) x %d port(s) = %d probes\n",
				len(targets), len(cfg.Ports), len(targets)*len(cfg.Ports))
			for _, t := range targets {
				_, _ = fmt.Fprintf(out, "  %s\n", t)
			}
			_, _ = fmt.Fprintf(out, "Settings: timeout %s, concurrency %d, rate %d/s, format %s\n",
				cfg.Timeout, cfg.Concurrency, cfg.Rate, cfg.Format)
			_, _ = fmt.Fprintln(out, "Scanning is not implemented yet (milestone 2); nothing was sent.")
			return nil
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
	f.SortFlags = false
	return cmd
}
