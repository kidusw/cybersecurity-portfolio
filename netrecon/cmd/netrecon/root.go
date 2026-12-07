package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/dns"
	"github.com/kidusw/cybersecurity-portfolio/netrecon/internal/scope"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes; see docs/design.md.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitOutOfScope  = 3
	exitInterrupted = 130
)

// usageError marks errors caused by bad flags or config (exit code 2).
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// run executes the CLI and returns the process exit code. It takes its
// dependencies as arguments so tests can drive it without a real terminal or
// real DNS. res is used both to resolve targets for the scope check and for
// DNS record lookups.
func run(ctx context.Context, args []string, stdout, stderr io.Writer, res dns.Resolver) int {
	root := newRootCmd(stdout, stderr, res)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return exitOK
	}
	_, _ = fmt.Fprintln(stderr, "netrecon:", err)

	var oos *scope.OutOfScopeError
	var usage usageError
	switch {
	case errors.As(err, &oos):
		return exitOutOfScope
	case errors.As(err, &usage):
		_, _ = fmt.Fprintln(stderr, "Run 'netrecon --help' for usage.")
		return exitUsage
	case errors.Is(err, context.Canceled):
		return exitInterrupted
	default:
		return exitError
	}
}

func newRootCmd(stdout, stderr io.Writer, res dns.Resolver) *cobra.Command {
	root := &cobra.Command{
		Use:   "netrecon",
		Short: "Scan an authorized scope for open TCP ports, services and TLS details",
		Long: `NetRecon scans hosts you are authorized to test for open TCP ports,
identifies services, inspects TLS and writes JSON or HTML reports.

Every scan needs a scope file; targets outside it are refused before any
packet is sent. Only scan systems you own or have written permission to test.`,
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return usageError{err}
	})
	root.AddCommand(newScanCmd(res), newReportCmd())
	return root
}
