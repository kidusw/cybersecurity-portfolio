package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/config"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/dns"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/orchestrator"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/reporter"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scanner"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scope"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/service"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/tlsinspect"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

func newScanCmd(res dns.Resolver) *cobra.Command {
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
	f.BoolVar(&cfg.NoService, "no-service", false, "skip service detection (no banner grab or probe on open ports)")
	f.BoolVar(&cfg.NoTLS, "no-tls", false, "skip TLS inspection (no handshake or certificate checks)")
	f.BoolVar(&cfg.NoDNS, "no-dns", false, "skip DNS record lookups (A, AAAA, MX, NS, TXT, PTR) for hostname targets")
	f.SortFlags = false
	return cmd
}

func runScan(ctx context.Context, cfg *config.Config, res dns.Resolver, stdout, stderr io.Writer) error {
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
	id := service.Identifier{Timeout: cfg.Timeout}
	if !cfg.NoService {
		opts.Identifier = id
	}
	if !cfg.NoTLS {
		insp := tlsinspect.Inspector{Timeout: cfg.Timeout}
		if !cfg.NoService {
			insp.Identify = id.IdentifyTLS
		}
		opts.TLS = insp
	}
	progress := newProgressPrinter(stderr)
	if progress != nil {
		opts.Progress = progress.update
	}
	result := orchestrator.Run(ctx, scanner.TCPProber{Timeout: cfg.Timeout}, targets, cfg.Ports, opts)
	if progress != nil {
		progress.finish()
	}
	report.Interrupted = result.Interrupted
	report.Hosts = result.Hosts
	report.Results = result.Ports
	report.Findings = result.Findings
	if !cfg.NoDNS && ctx.Err() == nil {
		report.DNS = lookupDNS(ctx, res, targets, cfg.Timeout, stderr)
	}
	report.FinishedAt = time.Now().UTC()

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

// lookupDNS queries DNS records once for every distinct hostname target. IP
// and CIDR targets are skipped, and so is localhost, which RFC 6761 keeps out
// of DNS. Lookup failures are warnings, not errors.
func lookupDNS(ctx context.Context, res dns.Resolver, targets []models.Target, timeout time.Duration, stderr io.Writer) map[string][]models.DNSRecord {
	out := map[string][]models.DNSRecord{}
	for _, t := range targets {
		if t.Host == "" || t.Host == t.IP.String() || isLocalhost(t.Host) {
			continue
		}
		if _, done := out[t.Host]; done {
			continue
		}
		recs, err := dns.Lookup(ctx, res, t.Host, timeout)
		var joined interface{ Unwrap() []error }
		if errors.As(err, &joined) {
			for _, e := range joined.Unwrap() {
				_, _ = fmt.Fprintf(stderr, "DNS warning: %v\n", e)
			}
		} else if err != nil {
			_, _ = fmt.Fprintf(stderr, "DNS warning: %v\n", err)
		}
		if recs == nil {
			recs = []models.DNSRecord{}
		}
		out[t.Host] = recs
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isLocalhost(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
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

	openByHost := map[string][]models.PortResult{}
	for _, r := range res.Ports {
		if r.State == models.StateOpen {
			key := r.IP.String()
			openByHost[key] = append(openByHost[key], r)
		}
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, h := range res.Hosts {
		ports := openByHost[h.IP.String()]
		if len(ports) == 0 {
			continue
		}
		_, _ = fmt.Fprintf(tw, "  %s\n", h.Target)
		for _, r := range ports {
			_, _ = fmt.Fprintf(tw, "    %d/tcp\t%s\n", r.Port, describeService(r.Service))
			if r.TLS != nil {
				// Under the service column; as the last cell it does not
				// widen the columns.
				_, _ = fmt.Fprintf(tw, "    \t%s\n", describeTLS(r.TLS))
			}
		}
	}
	_ = tw.Flush()

	if len(rep.Findings) > 0 {
		_, _ = fmt.Fprintf(w, "  Findings (%d):\n", len(rep.Findings))
		for _, f := range rep.Findings {
			_, _ = fmt.Fprintf(w, "    [%s] %s:%d  %s (%s)\n", f.Severity, f.Target, f.Port, f.Title, f.ID)
		}
	}

	hosts := make([]string, 0, len(rep.DNS))
	for h := range rep.DNS {
		hosts = append(hosts, h)
	}
	slices.Sort(hosts)
	for _, h := range hosts {
		recs := rep.DNS[h]
		if len(recs) == 0 {
			_, _ = fmt.Fprintf(w, "  DNS %s: no records\n", h)
			continue
		}
		_, _ = fmt.Fprintf(w, "  DNS %s:\n", h)
		for _, r := range recs {
			if r.Name != "" {
				_, _ = fmt.Fprintf(w, "    %-4s %s -> %s\n", r.Type, r.Name, r.Value)
			} else {
				_, _ = fmt.Fprintf(w, "    %-4s %s\n", r.Type, r.Value)
			}
		}
	}
}

// describeTLS formats TLS details for the terminal, e.g.
// "TLS 1.3, TLS_AES_128_GCM_SHA256; CN=lab.test; valid until 2027-01-01; trusted".
func describeTLS(t *models.TLSInfo) string {
	trust := "trusted"
	switch {
	case t.SelfSigned:
		trust = "self-signed"
	case !t.Verified:
		trust = "untrusted"
	}
	validity := "valid until " + t.NotAfter.Format("2006-01-02")
	if t.Expired {
		validity = "EXPIRED " + t.NotAfter.Format("2006-01-02")
	}
	return fmt.Sprintf("%s, %s; %s; %s; %s", t.Version, t.CipherSuite, t.Subject, validity, trust)
}

// describeService formats a service for the terminal, e.g.
// "ssh       OpenSSH 9.6p1 (high)". Every field was sanitized by the service
// package, so nothing here comes raw from the target.
func describeService(s *models.Service) string {
	if s == nil {
		return "open"
	}
	parts := []string{s.Name}
	if prod := strings.TrimSpace(s.Product + " " + s.Version); prod != "" {
		parts = append(parts, prod)
	}
	parts = append(parts, "("+s.Confidence+")")
	return strings.Join(parts, "\t")
}
