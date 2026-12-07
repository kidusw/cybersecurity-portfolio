package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/config"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/reporter"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/pkg/models"
)

// newReportCmd converts a saved JSON report into another format without
// rescanning: scan once with JSON (the source of truth), render HTML later.
func newReportCmd() *cobra.Command {
	var input, output, format string
	cmd := &cobra.Command{
		Use:   "report --input FILE [flags]",
		Short: "Render a saved JSON report as HTML (or re-indented JSON)",
		Example: `  netrecon report --input scan.json -o scan.html
  netrecon report --input scan.json --format json`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if input == "" {
				return usageError{errors.New("no input: pass --input with a JSON report from 'netrecon scan'")}
			}
			if format != config.FormatJSON && format != config.FormatHTML {
				return usageError{fmt.Errorf("--format must be %q or %q, got %q", config.FormatJSON, config.FormatHTML, format)}
			}
			rep, err := readReport(input)
			if err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			if output != "" && output != "-" {
				f, err := os.OpenFile(output, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // the user chooses where their report goes
				if err != nil {
					return fmt.Errorf("open report file: %w", err)
				}
				defer func() { _ = f.Close() }()
				out = f
			}
			if err := reporter.Write(out, format, rep); err != nil {
				return err
			}
			if out != cmd.OutOrStdout() {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Report written to %s\n", output)
			}
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVarP(&input, "input", "i", "", "JSON report written by 'netrecon scan' (required)")
	f.StringVarP(&output, "output", "o", "", `output file ("-" or empty for stdout)`)
	f.StringVar(&format, "format", config.FormatHTML, `output format: "html" or "json"`)
	return cmd
}

// readReport loads a JSON report and checks that it is one NetRecon can read.
func readReport(path string) (models.ScanReport, error) {
	var rep models.ScanReport
	f, err := os.Open(path) //nolint:gosec // the user names the report to read
	if err != nil {
		return rep, usageError{fmt.Errorf("open input: %w", err)}
	}
	defer func() { _ = f.Close() }()
	if err := json.NewDecoder(io.LimitReader(f, 512<<20)).Decode(&rep); err != nil {
		return rep, usageError{fmt.Errorf("%s is not a JSON report: %w", path, err)}
	}
	if rep.Tool != "netrecon" || rep.SchemaVersion != models.SchemaVersion {
		return rep, usageError{fmt.Errorf("%s is not a NetRecon schema %s report (tool %q, schema %q)",
			path, models.SchemaVersion, rep.Tool, rep.SchemaVersion)}
	}
	return rep, nil
}
