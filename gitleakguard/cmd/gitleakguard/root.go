package main

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"
)

// version is set at release time with -ldflags "-X main.version=...".
var version = "dev"

// Exit codes; see docs/design.md.
const (
	exitOK          = 0
	exitFindings    = 1
	exitUsage       = 2
	exitScanError   = 3
	exitInterrupted = 130
)

// usageError marks errors caused by bad flags or config (exit code 2).
type usageError struct{ err error }

func (e usageError) Error() string { return e.err.Error() }
func (e usageError) Unwrap() error { return e.err }

// errFindings is returned by a scan that found something, so the process
// exits with code 1 without printing an error.
var errFindings = errors.New("findings")

// run executes the CLI and returns the process exit code. It takes its
// streams as arguments so tests can drive it without a terminal.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRootCmd(stdout, stderr)
	root.SetArgs(args)
	return exitFor(root.ExecuteContext(ctx), stderr)
}

// exitFor maps the command's error to an exit code, printing it to stderr
// unless it only means "there were findings".
func exitFor(err error, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	var usage usageError
	switch {
	case errors.Is(err, errFindings):
		return exitFindings
	case errors.As(err, &usage):
		_, _ = fmt.Fprintln(stderr, "gitleakguard:", err)
		_, _ = fmt.Fprintln(stderr, "Run 'gitleakguard --help' for usage.")
		return exitUsage
	case errors.Is(err, context.Canceled):
		_, _ = fmt.Fprintln(stderr, "gitleakguard: interrupted")
		return exitInterrupted
	default:
		_, _ = fmt.Fprintln(stderr, "gitleakguard:", err)
		return exitScanError
	}
}

func newRootCmd(stdout, stderr io.Writer) *cobra.Command {
	root := &cobra.Command{
		Use:   "gitleakguard",
		Short: "Find exposed credentials in files and Git history",
		Long: `GitLeakGuard finds credentials (API keys, tokens, private keys, passwords in
connection strings) in a directory tree or a Git repository's history.

Secrets are masked in every output: only the first few characters are ever
shown. Nothing is sent anywhere; found credentials are not checked against
their providers.`,
		Version:       version,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return usageError{err}
	})
	root.SetVersionTemplate("gitleakguard {{.Version}}\n")
	root.AddCommand(newScanCmd(stdout, stderr), newRulesCmd(stdout))
	return root
}
