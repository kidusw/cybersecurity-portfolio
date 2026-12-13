package main

import (
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"unicode"

	"github.com/spf13/cobra"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/detect"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/rules"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/scan"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

type scanFlags struct {
	excludes    []string
	maxFileSize string
	noGitIgnore bool
	noGit       bool
	quiet       bool
	workers     int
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

Findings go to standard output, one per line, with the secret masked; the
summary and warnings go to standard error. Exit code 1 means findings.`,
		Example: `  gitleakguard scan
  gitleakguard scan ./service --exclude 'testdata/**' --exclude '*.min.js'
  gitleakguard scan config/prod.env`,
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
			size, err := parseSize(f.maxFileSize)
			if err != nil {
				return usageError{fmt.Errorf("--max-file-size: %w", err)}
			}
			rs, err := rules.Compile(rules.Builtin())
			if err != nil {
				return err
			}
			res, err := scan.Dir(cmd.Context(), root, detect.New(rs), scan.Options{
				Workers: f.workers,
				Source: source.Options{
					Excludes:    f.excludes,
					MaxFileSize: size,
					NoGitIgnore: f.noGitIgnore,
					NoGit:       f.noGit,
				},
			})
			if err != nil {
				return err
			}
			printFindings(stdout, res.Findings)
			if !f.quiet {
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
	fl.IntVar(&f.workers, "workers", 0, "files scanned in parallel (default: one per CPU)")
	_ = fl.MarkHidden("workers")
	return cmd
}

// printFindings writes one line per finding: location, severity, rule,
// masked secret.
func printFindings(w io.Writer, fs []models.Finding) {
	for _, f := range fs {
		_, _ = fmt.Fprintf(w, "%s:%d:%d  %-8s  %-24s  %s\n", printable(f.Location.Path),
			f.Location.StartLine, f.Location.StartColumn, f.Severity, f.RuleID, f.Masked)
	}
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
	_, _ = fmt.Fprintf(w, "%s in %s (%s), %s, ignore rules: %s\n", found, plural(res.Stats.Files, "file"),
		humanBytes(res.Stats.Bytes), res.Duration.Round(1e6), res.Stats.IgnoreMode)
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
