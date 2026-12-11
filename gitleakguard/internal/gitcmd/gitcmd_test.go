package gitcmd

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
)

func needGit(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
}

func TestArgsPutSafeConfigFirst(t *testing.T) {
	args := Args("log", "-p")
	if args[0] != "-c" || args[1] != SafeConfig[0] {
		t.Errorf("args start %v", args[:2])
	}
	if !slices.Equal(args[len(args)-2:], []string{"log", "-p"}) {
		t.Errorf("args end %v", args)
	}
}

func TestEnvDropsGitVariables(t *testing.T) {
	t.Setenv("GIT_EXTERNAL_DIFF", "evil")
	t.Setenv("GIT_DIR", "/elsewhere")
	t.Setenv("LC_ALL", "de_DE.UTF-8")
	env := Env()
	for _, kv := range env {
		if strings.HasPrefix(kv, "GIT_EXTERNAL_DIFF=") || strings.HasPrefix(kv, "GIT_DIR=") || kv == "LC_ALL=de_DE.UTF-8" {
			t.Errorf("%s kept", kv)
		}
	}
	for _, want := range []string{"LC_ALL=C", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"} {
		if !slices.Contains(env, want) {
			t.Errorf("%s missing", want)
		}
	}
}

func TestWorkTreeRoot(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	if _, ok := WorkTreeRoot(context.Background(), dir); ok {
		// Only possible if the temp directory is itself inside a repository.
		t.Skip("temp directory is inside a git work tree")
	}
	if _, err := Output(context.Background(), dir, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	root, ok := WorkTreeRoot(context.Background(), filepath.Join(dir, "sub"))
	want, _ := filepath.EvalSymlinks(dir)
	got, _ := filepath.EvalSymlinks(filepath.FromSlash(root))
	if !ok || !strings.EqualFold(got, want) {
		t.Errorf("root %q (%v), want %q", root, ok, want)
	}
}

func TestOutputReportsGitsError(t *testing.T) {
	needGit(t)
	_, err := Output(context.Background(), t.TempDir(), "log")
	if err == nil || !strings.Contains(err.Error(), "git log:") {
		t.Errorf("error %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Output(ctx, t.TempDir(), "version"); err == nil {
		t.Error("cancelled command succeeded")
	}
}

func TestMissingGit(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	if runtime.GOOS == "windows" {
		t.Setenv("PATHEXT", ".EXE")
	}
	if _, err := Output(context.Background(), t.TempDir(), "version"); !errors.Is(err, ErrNoGit) {
		t.Errorf("error %v", err)
	}
	if _, ok := WorkTreeRoot(context.Background(), t.TempDir()); ok {
		t.Error("work tree found without git")
	}
}

// TestHostileRepositoryCannotRunPrograms plants every config hook that would
// make git run a program, then runs the commands GitLeakGuard uses.
func TestHostileRepositoryCannotRunPrograms(t *testing.T) {
	needGit(t)
	dir := t.TempDir()
	marker := filepath.Join(t.TempDir(), "pwned")
	if _, err := Output(context.Background(), dir, "init", "-q"); err != nil {
		t.Fatal(err)
	}
	// A program that leaves a marker file if it ever runs.
	var prog string
	if runtime.GOOS == "windows" {
		prog = filepath.Join(dir, "evil.bat")
		writeFile(t, prog, "@echo off\r\necho x > \""+marker+"\"\r\n")
	} else {
		prog = filepath.Join(dir, "evil.sh")
		writeFile(t, prog, "#!/bin/sh\necho x > '"+marker+"'\n")
		if err := os.Chmod(prog, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.ToSlash(prog)
	for _, kv := range [][2]string{
		{"core.fsmonitor", p},
		{"core.hooksPath", filepath.ToSlash(dir)},
		{"diff.external", p},
		{"diff.evil.textconv", p},
		{"diff.evil.command", p},
		{"core.pager", p},
	} {
		if _, err := Output(context.Background(), dir, "config", kv[0], kv[1]); err != nil {
			t.Fatal(err)
		}
	}
	writeFile(t, filepath.Join(dir, ".gitattributes"), "* diff=evil\n")
	writeFile(t, filepath.Join(dir, "a.txt"), "one\n")
	run := func(args ...string) {
		t.Helper()
		if _, err := Output(context.Background(), dir, args...); err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
	}
	run("add", ".")
	run("-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--no-verify", "-m", "one")
	writeFile(t, filepath.Join(dir, "a.txt"), "two\n")
	run("-c", "user.name=t", "-c", "user.email=t@example.test", "commit", "-q", "--no-verify", "-am", "two")
	// Control: plain git does run the planted program, so the test below
	// cannot pass just because the plant is broken.
	plain := exec.Command("git", "diff", "HEAD~1", "HEAD")
	plain.Dir = dir
	_ = plain.Run()
	if _, err := os.Stat(marker); err != nil {
		t.Skipf("the planted diff driver did not run under plain git either: %v", err)
	}
	if err := os.Remove(marker); err != nil {
		t.Fatal(err)
	}
	// The reads GitLeakGuard does.
	run("ls-files", "-z", "--cached", "--others", "--exclude-standard")
	run("status", "--porcelain")
	run("log", "-p", "--no-ext-diff", "--no-textconv", "--end-of-options", "HEAD")
	run("diff", "--no-ext-diff", "--no-textconv", "HEAD~1", "HEAD")
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("a program from the repository's config ran")
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
