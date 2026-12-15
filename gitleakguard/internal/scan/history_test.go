package scan

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/internal/source"
	"github.com/kidusw/cybersecurity-portfolio/gitleakguard/pkg/models"
)

// repo is a throwaway Git repository with a fixed clock, so commit order
// and dates are the same on every machine.
type repo struct {
	t    *testing.T
	dir  string
	tick int
}

func newRepo(t *testing.T) *repo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main")
	return r
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	date := fmt.Sprintf("2026-01-%02dT12:00:00Z", 1+r.tick)
	cmd := exec.Command("git", append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.test",
		"-c", "commit.gpgsign=false", "-c", "core.autocrlf=false"}, args...)...)
	cmd.Dir = r.dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL="+os.DevNull, "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
	out, err := cmd.CombinedOutput()
	if err != nil && (len(args) == 0 || args[0] != "merge") {
		r.t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *repo) write(path, content string) {
	r.t.Helper()
	full := filepath.Join(r.dir, filepath.FromSlash(path))
	if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// commit stages everything and commits; it returns the commit's SHA.
func (r *repo) commit(msg string) string {
	r.t.Helper()
	r.tick++
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", msg)
	return r.git("rev-parse", "HEAD")
}

func (r *repo) scan(opts source.HistoryOptions) Result {
	r.t.Helper()
	res, err := History(context.Background(), r.dir, detector(r.t), HistoryOptions{Source: opts})
	if err != nil {
		r.t.Fatal(err)
	}
	return res
}

// Credentials built from parts, so this file holds none.
var (
	awsKey  = "AK" + "IA" + strings.Repeat("Q7ZK", 4)
	awsKey2 = "AK" + "IA" + strings.Repeat("M2XP", 4)
	ghToken = "gh" + "p_" + strings.Repeat("aB3dE5", 6)
	pemKey  = "-----BEGIN " + "RSA PRIVATE KEY-----\n" + strings.Repeat("MIIEowIBAAKCAQEA", 4) + "\n" +
		strings.Repeat("xY9", 10) + "\n-----END " + "RSA PRIVATE KEY-----\n"
)

func only(t *testing.T, res Result, rule string) models.Finding {
	t.Helper()
	var got []models.Finding
	for _, f := range res.Findings {
		if f.RuleID == rule {
			got = append(got, f)
		}
	}
	if len(got) != 1 {
		t.Fatalf("want one %s finding, got %d: %+v", rule, len(got), res.Findings)
	}
	return got[0]
}

// TestDeleteAndReAddIsOneFindingAtTheIntroducingCommit is milestone 4's
// central case: commit, change elsewhere, delete, re-add, rename.
func TestDeleteAndReAddIsOneFindingAtTheIntroducingCommit(t *testing.T) {
	r := newRepo(t)
	r.write("app/config.env", "PORT=80\nHOST=example.test\nAWS_ACCESS_KEY_ID="+awsKey+"\n")
	introduced := r.commit("add config")
	r.write("app/config.env", "PORT=8080\nHOST=example.test\nAWS_ACCESS_KEY_ID="+awsKey+"\n")
	r.commit("change port")
	r.git("rm", "-q", "app/config.env")
	r.commit("remove config")
	r.write("app/config.env", "AWS_ACCESS_KEY_ID="+awsKey+"\n")
	r.commit("restore config")
	r.git("mv", "app/config.env", "app/settings.env")
	r.commit("rename")

	res := r.scan(source.HistoryOptions{})
	f := only(t, res, "aws-access-key-id")
	if f.Commit == nil || f.Commit.SHA != introduced || f.Commit.Message != "add config" {
		t.Errorf("reported at %+v, want %s", f.Commit, introduced)
	}
	if f.Location.Path != "app/config.env" || f.Location.StartLine != 3 || f.Location.StartColumn != 19 {
		t.Errorf("location %+v", f.Location)
	}
	if f.Commits != 2 {
		t.Errorf("Commits = %d, want 2 (added, then re-added)", f.Commits)
	}
	if res.Stats.Commits != 5 || f.Commit.Author != "Test" || f.Commit.Email != "test@example.test" ||
		f.Commit.Date.Format("2006-01-02") != "2026-01-02" {
		t.Errorf("stats %+v commit %+v", res.Stats, f.Commit)
	}
	if strings.Contains(fmt.Sprintf("%+v", res), awsKey) {
		t.Error("secret in the result")
	}
}

func TestSameSecretInAnotherFileIsAnotherFinding(t *testing.T) {
	r := newRepo(t)
	r.write("a.env", "KEY="+awsKey+"\n")
	r.commit("a")
	r.write("b.env", "KEY="+awsKey+"\n")
	r.commit("b")
	res := r.scan(source.HistoryOptions{})
	if len(res.Findings) != 2 || res.Findings[0].Location.Path != "a.env" || res.Findings[1].Location.Path != "b.env" {
		t.Errorf("%+v", res.Findings)
	}
}

func TestLineNumbersComeFromTheHunk(t *testing.T) {
	r := newRepo(t)
	var lines []string
	for i := range 40 {
		lines = append(lines, fmt.Sprintf("line %d", i+1))
	}
	r.write("big.txt", strings.Join(lines, "\n")+"\n")
	r.commit("base")
	// Insert a token after line 10 and a private key after line 30.
	with := append([]string{}, lines[:10]...)
	with = append(with, "token: "+ghToken)
	with = append(with, lines[10:30]...)
	with = append(with, strings.Split(strings.TrimSuffix(pemKey, "\n"), "\n")...)
	with = append(with, lines[30:]...)
	r.write("big.txt", strings.Join(with, "\n")+"\n")
	r.commit("insert")
	res := r.scan(source.HistoryOptions{})
	if gh := only(t, res, "github-pat"); gh.Location.StartLine != 11 || gh.Location.StartColumn != 8 {
		t.Errorf("token at %+v", gh.Location)
	}
	// The key body starts on the line after BEGIN: 10 lines + token + 20 lines + BEGIN.
	if pk := only(t, res, "private-key"); pk.Location.StartLine != 33 || pk.Location.EndLine != 34 {
		t.Errorf("key at %+v", pk.Location)
	}
}

func TestMergesReportBranchSecretsAtTheBranchCommit(t *testing.T) {
	r := newRepo(t)
	r.write("f.txt", "a\nb\nc\n")
	r.commit("base")
	r.git("checkout", "-q", "-b", "side")
	r.write("side.env", "KEY="+awsKey+"\n")
	r.write("f.txt", "a\nSIDE\nc\n")
	sideCommit := r.commit("side work")
	r.git("checkout", "-q", "main")
	r.write("f.txt", "a\nMAIN\nc\n")
	r.commit("main work")
	r.git("merge", "-q", "side") // conflicts in f.txt
	// The resolution introduces a secret neither parent had: an "evil merge".
	r.write("f.txt", "a\nresolved\nc\ntoken: "+ghToken+"\n")
	merge := r.commit("merge side")

	res := r.scan(source.HistoryOptions{})
	if f := only(t, res, "aws-access-key-id"); f.Commit.SHA != sideCommit || f.Commits != 1 {
		t.Errorf("branch secret reported at %s (%d commits), want %s once", f.Commit.SHA, f.Commits, sideCommit)
	}
	if f := only(t, res, "github-pat"); f.Commit.SHA != merge || f.Location.StartLine != 4 {
		t.Errorf("evil-merge secret at %s line %d, want %s line 4", f.Commit.SHA, f.Location.StartLine, merge)
	}
}

func TestRefSelection(t *testing.T) {
	r := newRepo(t)
	r.write("main.txt", "ok\n")
	r.commit("main")
	r.git("checkout", "-q", "-b", "feature")
	r.write("feature.env", "KEY="+awsKey+"\n")
	r.commit("feature secret")
	r.git("checkout", "-q", "main")
	r.git("tag", "v1", "feature")

	if res := r.scan(source.HistoryOptions{}); len(res.Findings) != 0 {
		t.Errorf("HEAD scan saw the unmerged branch: %+v", res.Findings)
	}
	for _, opts := range []source.HistoryOptions{{Refs: []string{"feature"}}, {Refs: []string{"v1"}}, {All: true}, {Refs: []string{"main", "feature"}}} {
		if res := r.scan(opts); len(res.Findings) != 1 {
			t.Errorf("%+v: %d findings", opts, len(res.Findings))
		}
	}
	for _, bad := range []string{"nope", "--output=x", "-p", ""} {
		_, err := History(context.Background(), r.dir, detector(t), HistoryOptions{Source: source.HistoryOptions{Refs: []string{bad}}})
		var be *source.BadRefError
		if !errorsAs(err, &be) {
			t.Errorf("ref %q: error %v", bad, err)
		}
	}
}

func TestMaxCommitsAndSince(t *testing.T) {
	r := newRepo(t)
	r.write("one.env", "KEY="+awsKey+"\n")
	r.commit("one") // 2026-01-02
	r.write("two.env", "KEY="+awsKey2+"\n")
	r.commit("two") // 2026-01-03
	r.write("three.txt", "nothing\n")
	r.commit("three") // 2026-01-04

	if res := r.scan(source.HistoryOptions{MaxCommits: 1}); len(res.Findings) != 0 || res.Stats.Commits != 1 {
		t.Errorf("last commit only: %+v", res)
	}
	if res := r.scan(source.HistoryOptions{MaxCommits: 2}); len(res.Findings) != 1 || res.Findings[0].Location.Path != "two.env" {
		t.Errorf("last two commits: %+v", res.Findings)
	}
	if res := r.scan(source.HistoryOptions{Since: "2026-01-02T18:00:00Z"}); res.Stats.Commits != 2 || len(res.Findings) != 1 {
		t.Errorf("since: %d commits, %+v", res.Stats.Commits, res.Findings)
	}
}

func TestExcludesBinaryAndSizeLimit(t *testing.T) {
	r := newRepo(t)
	r.write("vendor/lib.env", "KEY="+awsKey+"\n")
	r.write("img.bin", "\x00\x01KEY="+awsKey2+"\x00")
	r.write("big.env", strings.Repeat("filler line\n", 200)+"KEY="+awsKey2+"\n")
	r.write("small.env", "TOKEN="+ghToken+"\n")
	r.commit("files")
	res := r.scan(source.HistoryOptions{Excludes: []string{"vendor/"}, MaxFileSize: 1000})
	if len(res.Findings) != 1 || res.Findings[0].Location.Path != "small.env" {
		t.Errorf("%+v", res.Findings)
	}
	for _, reason := range []string{source.SkipExcluded, source.SkipBinary, source.SkipTooLarge} {
		if res.Stats.Skipped[reason] != 1 {
			t.Errorf("skipped %s = %d: %+v", reason, res.Stats.Skipped[reason], res.Stats.Skipped)
		}
	}
}

func TestDeletionsAndModeChangesAddNothing(t *testing.T) {
	r := newRepo(t)
	r.write("a.env", "KEY="+awsKey+"\n")
	r.commit("add")
	r.git("update-index", "--chmod=+x", "a.env")
	r.commit("chmod")
	r.git("rm", "-q", "a.env")
	r.commit("delete")
	res := r.scan(source.HistoryOptions{})
	if len(res.Findings) != 1 || res.Findings[0].Commits != 1 || res.Stats.Files != 1 {
		t.Errorf("%+v %+v", res.Findings, res.Stats)
	}
}

func TestHistoryErrors(t *testing.T) {
	if _, err := History(context.Background(), t.TempDir(), detector(t), HistoryOptions{}); !errorsIs(err, source.ErrNotARepository) {
		t.Errorf("plain directory: %v", err)
	}
	r := newRepo(t)
	res, err := History(context.Background(), r.dir, detector(t), HistoryOptions{})
	if err != nil || len(res.Stats.Warnings) != 1 || !strings.Contains(res.Stats.Warnings[0], "no commits") {
		t.Errorf("empty repository: %+v %v", res.Stats, err)
	}
	r.write("a.txt", "a\n")
	r.commit("a")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := History(ctx, r.dir, detector(t), HistoryOptions{}); err == nil {
		t.Error("cancelled scan succeeded")
	}
	if _, err := History(context.Background(), r.dir, detector(t), HistoryOptions{Source: source.HistoryOptions{All: true, Refs: []string{"main"}}}); err == nil {
		t.Error("all + refs accepted")
	}
	if _, err := History(context.Background(), r.dir, detector(t), HistoryOptions{Source: source.HistoryOptions{Excludes: []string{"[bad"}}}); err == nil {
		t.Error("bad exclude accepted")
	}
}

// TestInlineAllowBelongsToTheCommittedLine checks that an allow comment
// covers only the commits whose added line carries it: a secret re-added
// later without the comment is reported, in either order.
func TestInlineAllowBelongsToTheCommittedLine(t *testing.T) {
	r := newRepo(t)
	r.write("a.go", `const k = "`+awsKey+`" // gitleakguard:allow fixture`+"\n")
	allowedAt := r.commit("fixture with allow")
	r.write("a.go", `const k = "`+awsKey+`"`+"\n")
	reportedAt := r.commit("comment dropped")
	r.write("b.env", "KEY="+awsKey2+"\n")
	laterReported := r.commit("b")
	r.write("b.env", "KEY="+awsKey2+" # gitleakguard:allow\n")
	r.commit("b allowed later")

	res := r.scan(source.HistoryOptions{})
	if len(res.Findings) != 2 || len(res.Allowed) != 2 {
		t.Fatalf("findings %+v\nallowed %+v", res.Findings, res.Allowed)
	}
	for _, c := range []struct {
		got  models.Finding
		path string
		sha  string
	}{
		{res.Findings[0], "a.go", reportedAt},
		{res.Findings[1], "b.env", laterReported},
		{res.Allowed[0], "a.go", allowedAt},
	} {
		if c.got.Location.Path != c.path || c.got.Commit.SHA != c.sha {
			t.Errorf("%s at %s, want %s at %s", c.got.Location.Path, c.got.Commit.SHA, c.path, c.sha)
		}
	}
	if res.Allowed[0].AllowedBy != "inline gitleakguard:allow comment" {
		t.Errorf("%+v", res.Allowed[0])
	}
}

// TestStagedScansOnlyWhatTheNextCommitAdds covers --staged: before the
// first commit, after it, unstaged edits ignored, staged line numbers.
func TestStagedScansOnlyWhatTheNextCommitAdds(t *testing.T) {
	r := newRepo(t)
	staged := func() Result {
		t.Helper()
		return r.scan(source.HistoryOptions{Staged: true})
	}
	if res := staged(); len(res.Findings) != 0 || res.Stats.IgnoreMode != source.IgnoreStaged || len(res.Stats.Warnings) != 0 {
		t.Fatalf("empty repository: %+v", res)
	}
	r.write("a.env", "KEY="+awsKey+"\n")
	r.git("add", "a.env")
	if f := only(t, staged(), "aws-access-key-id"); f.Commit != nil || f.Commits != 0 || f.Location.StartLine != 1 {
		t.Errorf("before the first commit: %+v", f)
	}
	r.commit("first")
	if res := staged(); len(res.Findings) != 0 {
		t.Errorf("committed secrets are not staged changes: %+v", res.Findings)
	}
	// An unstaged edit is not scanned; once staged, it is, at the line it
	// has in the staged file.
	r.write("a.env", "KEY="+awsKey+"\nPORT=1\nTOKEN="+ghToken+"\n")
	if res := staged(); len(res.Findings) != 0 {
		t.Errorf("unstaged edit scanned: %+v", res.Findings)
	}
	r.git("add", "a.env")
	res := staged()
	if f := only(t, res, "github-pat"); f.Location.StartLine != 3 || f.Commit != nil {
		t.Errorf("staged edit: %+v", f)
	}
	if len(res.Findings) != 1 || res.Stats.Commits != 0 || res.Stats.Files != 1 {
		t.Errorf("only the new line is scanned: %+v %+v", res.Findings, res.Stats)
	}
	// The same secret twice in one staged file is one finding, without a
	// commit count.
	r.write("b.env", "A="+ghToken+"\nB="+ghToken+"\n")
	r.git("add", "b.env")
	for _, f := range staged().Findings {
		if f.Location.Path == "b.env" && (f.Location.StartLine != 1 || f.Commits != 0) {
			t.Errorf("b.env: %+v", f)
		}
	}
}

func TestStagedRejectsCommitSelection(t *testing.T) {
	r := newRepo(t)
	_, err := History(context.Background(), r.dir, detector(t), HistoryOptions{Source: source.HistoryOptions{Staged: true, MaxCommits: 1}})
	if err == nil || !strings.Contains(err.Error(), "staged changes are not selected") {
		t.Errorf("err = %v", err)
	}
}
