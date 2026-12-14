package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/config"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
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
	branches      []string
	allRefs       bool
	since         string
	maxCommits    int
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

Findings go to standard output, one per line, with the secret masked; the
summary and warnings go to standard error. Exit code 1 means findings.`,
		Example: `  gitleakguard scan
  gitleakguard scan ./service --exclude 'testdata/**' --exclude '*.min.js'
  gitleakguard scan config/prod.env
  gitleakguard scan --history
  gitleakguard scan --history --all --since 2026-01-01`,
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
			if f.history {
				res, err = scan.History(cmd.Context(), root, det, scan.HistoryOptions{
					Workers: f.workers,
					Source: source.HistoryOptions{
						Refs:        f.branches,
						All:         f.allRefs,
						Since:       f.since,
						MaxCommits:  f.maxCommits,
						Excludes:    f.excludes,
						MaxFileSize: size,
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
				return usageError{fmt.Errorf("--history needs a Git repository: %s is not in one", printable(root))}
			case errors.As(err, &badRef):
				return usageError{err}
			case err != nil:
				return err
			}
			printFindings(stdout, res.Findings)
			if f.reportAllowed {
				printFindings(stdout, res.Allowed)
			}
			if !f.quiet {
				if cfg.Path != "" {
					_, _ = fmt.Fprintf(stderr, "config: %s\n", printable(cfg.Path))
				}
				printSummary(stderr, res)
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
	fl.StringVarP(&f.config, "config", "c", "", "read settings from this `file` instead of PATH/.gitleakguard.yml")
	fl.BoolVar(&f.noConfig, "no-config", false, "ignore .gitleakguard.yml: built-in rules, no allowlist")
	fl.BoolVar(&f.reportAllowed, "report-allowed", false, "also list allowed and filtered matches, with the reason")
	fl.BoolVar(&f.noFilters, "no-filters", false, "report matches the false-positive filters would drop (placeholders, low entropy, names)")
	fl.BoolVar(&f.history, "history", false, "scan the lines each commit added, instead of the files on disk")
	fl.StringArrayVar(&f.branches, "branch", nil, "with --history: scan from this branch, tag or commit (repeatable; default HEAD)")
	fl.BoolVar(&f.allRefs, "all", false, "with --history: scan from every branch, tag and remote ref")
	fl.StringVar(&f.since, "since", "", "with --history: only commits after this `date` (git date syntax, e.g. 2026-01-01 or \"2 weeks ago\")")
	fl.IntVar(&f.maxCommits, "max-commits", 0, "with --history: only the most recent `n` commits")
	fl.IntVar(&f.workers, "workers", 0, "files scanned in parallel (default: one per CPU)")
	_ = fl.MarkHidden("workers")
	return cmd
}

// checkHistoryFlags rejects history-only flags without --history, and
// file-only flags with it.
func checkHistoryFlags(cmd *cobra.Command, f scanFlags) error {
	historyOnly := []string{"branch", "all", "since", "max-commits"}
	filesOnly := []string{"no-git-ignore", "no-git"}
	for _, name := range historyOnly {
		if cmd.Flags().Changed(name) && !f.history {
			return usageError{fmt.Errorf("--%s needs --history", name)}
		}
	}
	for _, name := range filesOnly {
		if cmd.Flags().Changed(name) && f.history {
			return usageError{fmt.Errorf("--%s does not apply to --history (committed files are always scanned)", name)}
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

// printFindings writes one line per finding: location, severity, rule,
// masked secret, and for an allowed finding the reason.
func printFindings(w io.Writer, fs []models.Finding) {
	for _, f := range fs {
		allowed := ""
		switch {
		case f.AllowedBy != "":
			allowed = "  allowed: " + printable(f.AllowedBy)
		case f.FilteredBy != "":
			allowed = "  filtered: " + printable(f.FilteredBy)
		}
		commit := ""
		if f.Commit != nil {
			commit = fmt.Sprintf("  commit %.12s %s", f.Commit.SHA, f.Commit.Date.Format("2006-01-02"))
			if f.Commits > 1 {
				commit += fmt.Sprintf(" (+%d later)", f.Commits-1)
			}
		}
		_, _ = fmt.Fprintf(w, "%s:%d:%d  %-8s  %-24s  %s%s%s\n", printable(f.Location.Path),
			f.Location.StartLine, f.Location.StartColumn, f.Severity, f.RuleID, f.Masked, commit, allowed)
	}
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

func printSummary(w io.Writer, res scan.Result) {
	counts := map[models.Severity]int{}
	for _, f := range res.Findings {
		counts[f.Severity]++
	}
	var parts []string
	for _, s := range models.Severities {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	found := plural(len(res.Findings), "finding")
	if len(parts) > 0 {
		found += " (" + strings.Join(parts, ", ") + ")"
	}
	allowed := ""
	var byConfig, filtered int
	for _, a := range res.Allowed {
		if a.FilteredBy != "" {
			filtered++
		} else {
			byConfig++
		}
	}
	if byConfig > 0 {
		allowed += fmt.Sprintf("; %d allowed", byConfig)
	}
	if filtered > 0 {
		allowed += fmt.Sprintf("; %d filtered as not secrets", filtered)
	}
	if res.Stats.IgnoreMode == source.IgnoreHistory {
		_, _ = fmt.Fprintf(w, "%s in %s (%s, %s added), %s%s\n", found, plural(res.Stats.Commits, "commit"),
			plural(res.Stats.Files, "file change"), humanBytes(res.Stats.Bytes), res.Duration.Round(1e6), allowed)
	} else {
		_, _ = fmt.Fprintf(w, "%s in %s (%s), %s, ignore rules: %s%s\n", found, plural(res.Stats.Files, "file"),
			humanBytes(res.Stats.Bytes), res.Duration.Round(1e6), res.Stats.IgnoreMode, allowed)
	}
	if len(res.Stats.Skipped) > 0 {
		var skipped []string
		for _, reason := range []string{source.SkipIgnored, source.SkipExcluded, source.SkipBinary,
			source.SkipTooLarge, source.SkipSymlink, source.SkipSpecial, source.SkipMissing, source.SkipError} {
			if n := res.Stats.Skipped[reason]; n > 0 {
				skipped = append(skipped, fmt.Sprintf("%d %s", n, reason))
			}
		}
		_, _ = fmt.Fprintf(w, "skipped: %s\n", strings.Join(skipped, ", "))
	}
	for _, warn := range res.Stats.Warnings {
		_, _ = fmt.Fprintln(w, "warning:", printable(warn))
	}
}

// printable replaces control characters, so a hostile file name cannot
// send escape sequences to the terminal.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

func plural(n int, word string) string {
	if n == 1 {
		return "1 " + word
	}
	return strconv.Itoa(n) + " " + word + "s"
}

func humanBytes(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(n)/(1<<10))
	}
	return plural(int(n), "byte")
}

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
