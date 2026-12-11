// Package gitcmd runs git defensively.
//
// The repository being scanned is untrusted: its config can name programs
// for git to run (core.fsmonitor, diff and textconv drivers, hooks). Every
// call made here overrides those settings, runs git directly (never through
// a shell), and uses a fixed environment, so scanning a hostile repository
// cannot run code from it (docs/design.md, Decision: the git CLI).
package gitcmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// ErrNoGit means no git executable was found on PATH.
var ErrNoGit = errors.New("git is not installed or not on PATH")

// SafeConfig is passed as -c options before every git command.
var SafeConfig = []string{
	"core.fsmonitor=false", // core.fsmonitor can name a hook program to run
	"core.hooksPath=" + os.DevNull,
	"core.pager=cat",
	"core.quotePath=false", // paths as UTF-8, not octal escapes
	"core.untrackedCache=false",
	"diff.external=", // no external diff program
	"color.ui=false",
	"log.showSignature=false", // would run gpg
	"protocol.allow=never",    // never fetch anything (submodules, promisor remotes)
}

// Env returns the environment for git: the caller's, minus variables that
// change what git reads or runs, plus fixed values for parsing.
func Env() []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(strings.ToUpper(name), "GIT_"):
			continue // GIT_DIR, GIT_EXTERNAL_DIFF, GIT_CONFIG_* and friends
		case strings.EqualFold(name, "LC_ALL"), strings.EqualFold(name, "LANG"):
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",    // no system-wide config
		"GIT_TERMINAL_PROMPT=0",    // never wait for a password
		"GIT_OPTIONAL_LOCKS=0",     // read-only: do not refresh the index
		"GIT_NO_REPLACE_OBJECTS=1", // see the real history, not replacements
		"GIT_PAGER=cat",
	)
}

// Args returns the full argument list for a git command: the safe config
// options, then args.
func Args(args ...string) []string {
	out := make([]string, 0, 2*len(SafeConfig)+len(args))
	for _, c := range SafeConfig {
		out = append(out, "-c", c)
	}
	return append(out, args...)
}

// Command builds a git command that runs in dir.
func Command(ctx context.Context, dir string, args ...string) (*exec.Cmd, error) {
	bin, err := exec.LookPath("git")
	if err != nil {
		return nil, ErrNoGit
	}
	// G204: git is run directly, never through a shell, so arguments are not
	// re-parsed; callers put user values after --end-of-options.
	cmd := exec.CommandContext(ctx, bin, Args(args...)...) //nolint:gosec // see above
	cmd.Dir = dir
	cmd.Env = Env()
	return cmd, nil
}

// Output runs git in dir and returns its standard output. A failure is
// returned with git's standard error in the message.
func Output(ctx context.Context, dir string, args ...string) ([]byte, error) {
	cmd, err := Command(ctx, dir, args...)
	if err != nil {
		return nil, err
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("git %s: %s", args[0], msg)
	}
	return out, nil
}

// WorkTreeRoot returns the top of the work tree containing dir, or ok=false
// if dir is not inside a git work tree (or git is missing).
func WorkTreeRoot(ctx context.Context, dir string) (root string, ok bool) {
	out, err := Output(ctx, dir, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}
