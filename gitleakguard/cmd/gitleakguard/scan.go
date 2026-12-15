package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/config"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/gitcmd"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/report"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/scan"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

type scanFlags struct {
	excludes      []string
	maxFileSize   string
	noGitIgnore   bool
	noGit         bool
	quiet         bool
	workers       int
	config        string
	noConfig      bool
	reportAllowed bool
	noFilters     bool
	history       bool
	staged        bool
	branches      []string
	allRefs       bool
	since         string
	maxCommits    int
	format        string
	output        string
	sarif         string
}

func newScanCmd(stdout, stderr io.Writer) *cobra.Command {
	var f scanFlags
	cmd := &cobra.Command{
		Use:   "scan [PATH]",
		Short: "Scan a directory or file for credentials",
		Long: `Scan a directory tree (default: the current directory) or a single file.

Inside a Git work tree, the files scanned are the ones git lists: tracked
files and untracked files that are not ignored. Elsewhere, .gitignore files
are applied by GitLeakGuard itself.

Matches that look like placeholders (changeme, AWS's EXAMPLE keys,
${VAR}), have too little entropy, or are names or code rather than values
are filtered out and counted; --no-filters reports them. A line containing
gitleakguard:allow is never reported.

Settings come from .gitleakguard.yml in the scanned directory, or the file
given with --config: custom rules, disabled or overridden built-in rules,
and allowlist entries (see docs/config.md). Allowed findings do not fail the
scan; --report-allowed lists them with the reason.

With --history, the lines added by every commit reachable from HEAD (or
--branch, or --all) are scanned instead, oldest first. A secret added to
the same file by several commits is reported once, at the commit that first
added it. A secret that was added and later deleted is still reported: it
is in the repository's history until the history is rewritten.

With --staged, only the lines staged for the next commit are scanned (the
index against HEAD): run from a pre-commit hook, it stops a secret before it
enters the history at all. Line numbers are those of the staged file.

Findings go to standard output (or --output), one per line, with the
secret masked; the summary and warnings go to standard error. --format json
writes a JSON report (docs/report.schema.json) and --format sarif a SARIF
2.1.0 log for code scanning; allowed and filtered matches are included only
with --report-allowed (in SARIF, as suppressed results). The exit code is
the same in every format: 1 means findings.`,
		Example: `  gitleakguard scan
  gitleakguard scan ./service --exclude 'testdata/**' --exclude '*.min.js'
  gitleakguard scan config/prod.env
  gitleakguard scan --history
  gitleakguard scan --history --all --since 2026-01-01
  gitleakguard scan --staged
  gitleakguard scan --format sarif --output gitleakguard.sarif`,
		Args: func(_ *cobra.Command, args []string) error {
			if len(args) > 1 {
				return usageError{fmt.Errorf("scan takes one path, got %d", len(args))}
			}
			return nil
		},
		RunE: func(cmd *cobra.Command, args []string) error {
			root := "."
			if len(args) == 1 {
				root = args[0]
			}
			if err := checkHistoryFlags(cmd, f); err != nil {
				return err
			}
			if !slices.Contains(report.Formats, f.format) {
				return usageError{fmt.Errorf("--format %q: want %s", f.format, strings.Join(report.Formats, ", "))}
			}
			size, err := parseSize(f.maxFileSize)
			if err != nil {
				return usageError{fmt.Errorf("--max-file-size: %w", err)}
			}
			cfg, err := loadConfig(root, f)
			if err != nil {
				return err
			}
			det := detect.New(cfg.Rules).WithAllowlist(cfg.Allow)
			if f.noFilters {
				det = det.WithoutFilters()
			}
			var res scan.Result
			if f.history || f.staged {
				res, err = scan.History(cmd.Context(), root, det, scan.HistoryOptions{
					Workers: f.workers,
					Source: source.HistoryOptions{
						Refs:        f.branches,
						All:         f.allRefs,
						Since:       f.since,
						MaxCommits:  f.maxCommits,
						Excludes:    f.excludes,
						MaxFileSize: size,
						Staged:      f.staged,
					},
				})
			} else {
				res, err = scan.Dir(cmd.Context(), root, det, scan.Options{
					Workers: f.workers,
					Source: source.Options{
						Excludes:    f.excludes,
						MaxFileSize: size,
						NoGitIgnore: f.noGitIgnore,
						NoGit:       f.noGit,
					},
				})
			}
			var badRef *source.BadRefError
			switch {
			case errors.Is(err, source.ErrNotARepository):
				return usageError{fmt.Errorf("--%s needs a Git repository: %s is not in one", gitMode(f), printable(root))}
			case errors.As(err, &badRef):
				return usageError{err}
			case err != nil:
				return err
			}
			rep := report.New(res, report.Meta{Version: version, Config: cfg.Path})
			sarifOpts := report.SARIFOptions{WithAllowed: f.reportAllowed}
			if f.format == "sarif" || f.sarif != "" {
				sarifOpts.URIPrefix = repoPrefix(cmd.Context(), root, f)
			}
			if err := writeReport(stdout, f.output, f.format, rep, cfg.Rules, sarifOpts); err != nil {
				if f.output != "" {
					return fmt.Errorf("--output: %w", err)
				}
				return fmt.Errorf("writing the report: %w", err)
			}
			if f.sarif != "" {
				if err := writeReport(nil, f.sarif, "sarif", rep, cfg.Rules, sarifOpts); err != nil {
					return fmt.Errorf("--sarif: %w", err)
				}
			}
			if !f.quiet {
				if cfg.Path != "" {
					_, _ = fmt.Fprintf(stderr, "config: %s\n", printable(cfg.Path))
				}
				report.Summary(stderr, rep)
			}
			if len(res.Findings) > 0 {
				return errFindings
			}
			return nil
		},
	}
	fl := cmd.Flags()
	fl.StringArrayVar(&f.excludes, "exclude", nil, "skip paths matching this gitignore-style `glob` (repeatable)")
	fl.StringVar(&f.maxFileSize, "max-file-size", "1MiB", "skip files larger than this (`size`: bytes, or with KB, KiB, MB, MiB)")
	fl.BoolVar(&f.noGitIgnore, "no-git-ignore", false, "scan files that .gitignore excludes too")
	fl.BoolVar(&f.noGit, "no-git", false, "do not run git; apply .gitignore files directly")
	fl.BoolVarP(&f.quiet, "quiet", "q", false, "print findings only, no summary")
	fl.StringVarP(&f.format, "format", "f", "text", "output `format`: text, json or sarif")
	fl.StringVarP(&f.output, "output", "o", "", "write findings to this `file` instead of standard output")
	fl.StringVar(&f.sarif, "sarif", "", "also write a SARIF log to this `file` (for CI: readable findings and SARIF from one scan)")
	fl.StringVarP(&f.config, "config", "c", "", "read settings from this `file` instead of PATH/.gitleakguard.yml")
	fl.BoolVar(&f.noConfig, "no-config", false, "ignore .gitleakguard.yml: built-in rules, no allowlist")
	fl.BoolVar(&f.reportAllowed, "report-allowed", false, "also list allowed and filtered matches, with the reason")
	fl.BoolVar(&f.noFilters, "no-filters", false, "report matches the false-positive filters would drop (placeholders, low entropy, names)")
	fl.BoolVar(&f.history, "history", false, "scan the lines each commit added, instead of the files on disk")
	fl.BoolVar(&f.staged, "staged", false, "scan only the lines staged for the next commit (for a pre-commit hook)")
	fl.StringArrayVar(&f.branches, "branch", nil, "with --history: scan from this branch, tag or commit (repeatable; default HEAD)")
	fl.BoolVar(&f.allRefs, "all", false, "with --history: scan from every branch, tag and remote ref")
	fl.StringVar(&f.since, "since", "", "with --history: only commits after this `date` (git date syntax, e.g. 2026-01-01 or \"2 weeks ago\")")
	fl.IntVar(&f.maxCommits, "max-commits", 0, "with --history: only the most recent `n` commits")
	fl.IntVar(&f.workers, "workers", 0, "files scanned in parallel (default: one per CPU)")
	_ = fl.MarkHidden("workers")
	return cmd
}

// repoPrefix is the scan root's path inside its Git work tree ("svc/" for
// a scan of svc), so SARIF locations are relative to the repository root;
// "" outside a work tree, with --no-git, or if git is unavailable.
func repoPrefix(ctx context.Context, root string, f scanFlags) string {
	if f.noGit {
		return ""
	}
	dir := root
	if info, err := os.Stat(root); err == nil && !info.IsDir() {
		dir = filepath.Dir(root)
	}
	out, err := gitcmd.Output(ctx, dir, "rev-parse", "--show-prefix")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// gitMode names the git-based scan mode in use, for messages.
func gitMode(f scanFlags) string {
	if f.staged {
		return "staged"
	}
	return "history"
}

// checkHistoryFlags rejects history-only flags without --history, and
// file-only flags with it.
func checkHistoryFlags(cmd *cobra.Command, f scanFlags) error {
	historyOnly := []string{"branch", "all", "since", "max-commits"}
	filesOnly := []string{"no-git-ignore", "no-git"}
	if f.history && f.staged {
		return usageError{errors.New("--history and --staged together")}
	}
	for _, name := range historyOnly {
		if cmd.Flags().Changed(name) && !f.history {
			return usageError{fmt.Errorf("--%s needs --history", name)}
		}
	}
	for _, name := range filesOnly {
		if cmd.Flags().Changed(name) && (f.history || f.staged) {
			return usageError{fmt.Errorf("--%s does not apply to --%s (git decides which files are in it)", name, gitMode(f))}
		}
	}
	switch {
	case f.allRefs && len(f.branches) > 0:
		return usageError{errors.New("--all and --branch together")}
	case f.maxCommits < 0:
		return usageError{errors.New("--max-commits must be positive")}
	case cmd.Flags().Changed("since") && strings.TrimSpace(f.since) == "":
		return usageError{errors.New("--since is empty")}
	}
	return nil
}

// writeReport writes the findings in format to the file named by output,
// or to w if output is empty.
func writeReport(w io.Writer, output, format string, rep models.Report, ruleSet []*rules.Rule,
	sarifOpts report.SARIFOptions,
) (err error) {
	if output != "" {
		file, openErr := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // G304: the user names the output file
		if openErr != nil {
			return openErr
		}
		defer func() {
			if cerr := file.Close(); err == nil {
				err = cerr
			}
		}()
		w = file
	}
	switch format {
	case "json":
		return report.JSON(w, rep)
	case "sarif":
		return report.SARIF(w, rep, ruleSet, sarifOpts)
	}
	return report.Text(w, rep, sarifOpts.WithAllowed)
}

// loadConfig finds and loads the settings for a scan of root. Config errors
// are usage errors (exit code 2).
func loadConfig(root string, f scanFlags) (*config.Config, error) {
	if f.noConfig {
		if f.config != "" {
			return nil, usageError{errors.New("--config and --no-config together")}
		}
		return config.Default()
	}
	path := f.config
	if path == "" {
		dir := root
		if info, err := os.Stat(root); err == nil && !info.IsDir() {
			dir = filepath.Dir(root)
		}
		found, err := config.Find(dir)
		if err != nil {
			return nil, usageError{err}
		}
		if found == "" {
			return config.Default()
		}
		path = found
	}
	cfg, err := config.Load(path)
	if err != nil {
		return nil, usageError{err}
	}
	return cfg, nil
}

// printable replaces control and bidirectional formatting characters.
func printable(s string) string { return report.Printable(s) }

// parseSize reads "1048576", "512KB", "1MiB", "2mb".
func parseSize(s string) (int64, error) {
	t := strings.ToLower(strings.TrimSpace(s))
	units := []struct {
		suffix string
		mult   int64
	}{{"kib", 1 << 10}, {"mib", 1 << 20}, {"gib", 1 << 30}, {"kb", 1000}, {"mb", 1000 * 1000},
		{"gb", 1000 * 1000 * 1000}, {"k", 1 << 10}, {"m", 1 << 20}, {"g", 1 << 30}, {"b", 1}}
	mult := int64(1)
	for _, u := range units {
		if strings.HasSuffix(t, u.suffix) {
			t, mult = strings.TrimSpace(strings.TrimSuffix(t, u.suffix)), u.mult
			break
		}
	}
	n, err := strconv.ParseInt(t, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid size %q", s)
	}
	if n > (1<<62)/mult {
		return 0, errors.New("size too large")
	}
	return n * mult, nil
}
