package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func gitRepo(t *testing.T) (dir string, git func(args ...string)) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir = t.TempDir()
	git = func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=T", "-c", "user.email=t@example.test",
			"-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
			"GIT_AUTHOR_DATE=2026-02-03T04:05:06Z", "GIT_COMMITTER_DATE=2026-02-03T04:05:06Z")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q", "-b", "main")
	return dir, git
}

func TestScanHistory(t *testing.T) {
	dir, git := gitRepo(t)
	key := "AK" + "IA" + strings.Repeat("Q7ZK", 4)
	if err := os.WriteFile(filepath.Join(dir, "old.env"), []byte("KEY="+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-qm", "add key")
	git("rm", "-q", "old.env")
	git("commit", "-qm", "remove key")

	// The working tree is clean now; only history has the key.
	if code, out, _ := runCLI(t, "scan", dir); code != exitOK || out != "" {
		t.Errorf("file scan: exit %d %q", code, out)
	}
	code, out, errOut := runCLI(t, "scan", "--history", dir)
	if code != exitFindings || !strings.HasPrefix(out, "old.env:1:5  high      aws-access-key-id         AKIA****  commit ") ||
		!strings.Contains(out, " 2026-02-03\n") || strings.Contains(out+errOut, key) {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "1 finding (1 high) in 2 commits (1 file change, ") {
		t.Errorf("summary: %s", errOut)
	}
	if code, out, _ := runCLI(t, "scan", "--history", "--max-commits", "1", dir); code != exitOK || out != "" {
		t.Errorf("--max-commits 1: exit %d %q", code, out)
	}
	if code, _, _ := runCLI(t, "scan", "--history", "--all", "--since", "2026-01-01", dir); code != exitFindings {
		t.Errorf("--all --since: exit %d", code)
	}
}

func TestHistoryUsageErrors(t *testing.T) {
	dir, git := gitRepo(t)
	git("commit", "-q", "--allow-empty", "-m", "empty")
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"scan", "--branch", "main", dir}, "--branch needs --history"},
		{[]string{"scan", "--since", "2026-01-01", dir}, "--since needs --history"},
		{[]string{"scan", "--history", "--no-git-ignore", dir}, "does not apply to --history"},
		{[]string{"scan", "--history", "--all", "--branch", "main", dir}, "--all and --branch together"},
		{[]string{"scan", "--history", "--max-commits", "-1", dir}, "must be positive"},
		{[]string{"scan", "--history", "--since", " ", dir}, "--since is empty"},
		{[]string{"scan", "--history", "--branch", "nope", dir}, `"nope" is not a branch`},
		{[]string{"scan", "--history", "--branch", "--upload-pack=x", dir}, "is not a branch"},
		{[]string{"scan", "--history", t.TempDir()}, "needs a Git repository"},
	}
	for _, tt := range tests {
		code, _, errOut := runCLI(t, tt.args...)
		if code != exitUsage || !strings.Contains(errOut, tt.want) {
			t.Errorf("%v: exit %d, %s", tt.args, code, errOut)
		}
	}
}

func TestStagedFlag(t *testing.T) {
	dir, git := gitRepo(t)
	token := "gh" + "p_" + strings.Repeat("Zq8", 12)
	if err := os.WriteFile(filepath.Join(dir, "x.env"), []byte("ok=1\nTOKEN="+token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runCLI(t, "scan", "--staged", dir)
	if code != 0 || out != "" || !strings.Contains(errOut, "0 findings in 0 staged files") {
		t.Errorf("nothing staged: exit %d %q %q", code, out, errOut)
	}
	git("add", "x.env")
	code, out, errOut = runCLI(t, "scan", "--staged", dir)
	if code != exitFindings || !strings.HasPrefix(out, "x.env:2:7  critical  github-pat") || strings.Contains(out, "commit") ||
		!strings.Contains(errOut, "1 finding (1 critical) in 1 staged file") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
	for _, tc := range []struct{ args, want string }{
		{"--staged --history", "--history and --staged together"},
		{"--staged --no-git", "--no-git does not apply to --staged"},
		{"--staged --since 2026-01-01", "--since needs --history"},
	} {
		code, _, errOut := runCLI(t, append(append([]string{"scan"}, strings.Fields(tc.args)...), dir)...)
		if code != exitUsage || !strings.Contains(errOut, tc.want) {
			t.Errorf("%s: exit %d %s", tc.args, code, errOut)
		}
	}
	code, _, errOut = runCLI(t, "scan", "--staged", t.TempDir())
	if code != exitUsage || !strings.Contains(errOut, "--staged needs a Git repository") {
		t.Errorf("exit %d %s", code, errOut)
	}
}
