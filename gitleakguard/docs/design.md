# GitLeakGuard design

## Goals

1. Find credentials that were committed or are about to be: in a working tree, in staged changes, and in every commit of a repository's history.
2. Never spread the secrets it finds. A scanner's output goes to CI logs, SARIF uploads, chat and tickets; if it printed what it found, it would be one more leak.
3. Be quiet when there is nothing to fix. A scanner that cries wolf gets disabled, so false-positive filtering is a first-class stage with its own tests and numbers, not an afterthought.
4. Fit CI: exit codes, SARIF for GitHub code scanning, a ready-made Action, stable fingerprints so a fixed or accepted finding stays closed.

## Decision: the git CLI for history, not go-git

History scanning needs, for every commit reachable from the chosen refs, the lines it added and where (file, line number), plus commit metadata. The two ways to get that from Go:

| | git CLI (`git log -p`) | go-git (pure Go library) |
|---|---|---|
| Speed | Git's own C diff machinery, streamed: one process, output read as it is produced | Diffs computed in Go object by object; markedly slower and more memory-hungry on large histories (this is why gitleaks moved from go-git to `git log -p`) |
| Compatibility | Whatever the user's git understands: every pack format, partial and shallow clones, worktrees, SHA-256 repositories, `safe.directory` rules | Lags behind git; gaps in partial clones, newer extensions and SHA-256 support mean some real repositories cannot be read |
| Dependencies | Needs a `git` binary (present wherever there is a repository to scan, and in every CI runner) | None outside Go; a large dependency tree |
| Risk | git runs with the repository's config, which can name programs to execute (see below) | Never executes anything |
| Testability | Tests build real repositories with the same git | Same |

**Choice: the git CLI.** Speed and the guarantee of reading any repository the user's own git can read matter more for a history scanner than avoiding one binary that is already installed wherever repositories exist. The risk column is handled by running git defensively:

- Every call (`internal/gitcmd`) passes `-c core.fsmonitor=false -c core.hooksPath=<null device> -c diff.external= -c core.pager=cat -c log.showSignature=false -c protocol.allow=never`, plus `--no-ext-diff --no-textconv` on `log`/`diff`, so repository config cannot make git run a program or fetch anything. GitLeakGuard runs no command that would trigger hooks. A test plants each of these (fsmonitor, hooks, an external diff, a textconv and diff-driver command through `.gitattributes`, a pager), first shows that plain `git diff` runs the planted program, then runs GitLeakGuard's git commands and checks that nothing ran.
- Commands are executed directly (`exec.Command`, never a shell); user-supplied values (branch names, `--since`) are passed after `--end-of-options` or validated, so a value starting with `-` cannot become an option.
- Output is parsed in a fixed format (`--format` with NUL separators, `-z`, `--no-color`, `core.quotePath=false`) so commit messages or file names cannot break the parser.
- The environment is the caller's minus every `GIT_*` variable (`GIT_DIR`, `GIT_EXTERNAL_DIFF`, `GIT_CONFIG_*` and others change what git reads or runs), plus `LC_ALL=C`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0` (never wait for a password), `GIT_OPTIONAL_LOCKS=0` (do not write the index while reading) and `GIT_NO_REPLACE_OBJECTS=1`.

The working-tree scan does not need git at all (below), so `scan PATH` works on any directory, inside a repository or not.

## Sources

**Directory walk (`internal/source/files.go`).** `filepath.WalkDir` over the tree with these rules, in order:

1. `.git` directories are never entered.
2. Excludes from `--exclude` and the config file (glob patterns, `**` supported).
3. `.gitignore` files, applied with git's semantics. Inside a git work tree, the authoritative answer comes from git itself: `git ls-files -z --cached --others --exclude-standard` lists exactly the files git would consider, honouring nested `.gitignore`s, `.git/info/exclude` and the user's global excludes. Tracked files are scanned even when a `.gitignore` pattern matches them, because they are in the repository. Outside a repository, GitLeakGuard's own matcher applies `.gitignore` files it finds (nested files, negation, directory-only patterns, anchoring). A test builds a tree with nested `.gitignore` files, negation, anchoring and directory-only patterns and requires the matcher's file list to equal `git ls-files --others --exclude-standard` on the same tree (the same rules `git check-ignore` applies). `--no-git-ignore` scans everything.
4. Symlinks are not followed (a link can point outside the tree, or at itself), and neither are devices, pipes or submodule directories.
5. Files over `--max-file-size` (default 1 MiB) are skipped and counted: minified bundles and data dumps are slow to scan and rarely hold hand-written secrets.
6. Binary files are skipped: a NUL byte in the first 8 KiB, as git decides. UTF-16 files with a BOM are decoded rather than skipped, because Windows tools write config files that way. Invalid UTF-8 (Latin-1 and other legacy encodings) is kept with the bad bytes replaced, so the ASCII parts, where credentials are, can still match.

Skipped files are counted by reason in the report's stats, so "0 findings" can be told apart from "0 files read".

**History (`internal/source/history.go`).** One streamed `git log -p -U0 --cc -M --topo-order --reverse` through the hardened runner, with `--no-ext-diff --no-textconv --no-color --no-abbrev`, explicit `--src-prefix=a/ --dst-prefix=b/` (so a user's `diff.noprefix` or `diff.mnemonicPrefix` cannot change the paths) and a commit header line that starts with a control character (`\x1e`) and separates its fields with `\x1f`:

- **Only added lines are scanned,** because a removed line was scanned in the commit that added it. With zero lines of context, every content line is an addition or a removal; line numbers in the new file come from the hunk headers, and consecutive added lines are scanned together (a private key spans several), each run at its real line number (`Detector.ScanAt`).
- **Oldest first, parents before children** (`--topo-order --reverse`), so the first commit that adds a secret is the one reported.
- **Merges: dense combined diff (`--cc`), not a diff against the first parent.** Against the first parent, every line merged in from a branch would be "added" again by the merge commit. In a combined diff, a line counts as added only if it is new relative to *every* parent (`++` with two parents), which is exactly what a conflict resolution introduced (an "evil merge"); lines that came from a branch were scanned at the branch's own commits. Measured with real repositories in the tests: a secret committed on a branch is reported at that branch commit once, and a secret typed into a conflict resolution is reported at the merge.
- **Renames** (`-M`): a renamed file shows only its changed lines, so moving a file does not re-report its secrets.
- **Parsing is a state machine** that knows whether it is in a file header or a hunk, so added lines that look like headers (`+++ b/x`, `@@ ...`, `diff --git ...`) are content, and quoted paths (`"b/sp ace\tq"`) are unquoted. Lines over `--max-file-size` mark the file change as too large but keep their first 4 KiB, so an enormous commit subject cannot hide a commit header and misattribute the next commit's lines.
- **Refs:** `HEAD` by default, `--branch` (repeatable) or `--all`. Each ref is checked with `rev-parse --verify --end-of-options` first and passed after `--end-of-options`, so a value such as `--upload-pack=...` is an unknown branch, never an option. `--since` and `--max-commits` are passed as `--since=...` and `--max-count=...`.
- `.gitignore` does not apply (committed files are in the repository whatever it says); `--exclude` and the size limit do. Binary changes are skipped as git reports them.

**Staged changes (`--staged`).** The same parser over `git diff --cached -U0 -M` (same hardened flags): the index against `HEAD`, or against the empty tree before the first commit, which is exactly what the next commit will add. There are no commit headers, so findings carry no commit, and line numbers are those of the staged file. Unstaged edits are not scanned, because they are not what is being committed. This is what the pre-commit hook runs.

## Detection

A rule is: ID (`aws-access-key-id`), description, severity, Go regex, which capture group is the secret, keywords, an optional minimum entropy, and tags.

- **Keyword prefilter, per line.** Each rule lists cheap literal keywords (`akia`, `ghp_`, `xoxb-`, `-----begin`, `passw`). The text is lowercased once (ASCII only, so byte offsets do not move), each keyword is found with `strings.Index`, and a rule's regex runs only on the lines that contain one of its keywords. Multi-line rules (private keys) run on the whole text, and only if a keyword occurs. Running regexes on whole files was 3.6 MB/s on the secret-dense corpus; per-line matching doubled that there and gives about 60 MB/s per core on ordinary source code (Go's `net` package, 4.5 MB). Files are scanned in parallel, one worker per CPU. A side effect: a single-line rule cannot match across a line break, which is what single-line formats need anyway.
- **Overlaps.** A generic rule gives way to a format rule that matched overlapping text (`GITHUB_TOKEN = "ghp_..."` is one GitHub token finding, not also a generic secret). Two rules of the same kind on the same span report once.
- **Positions.** Lines are 1-based; columns are 1-based and count runes; the end column is the one after the secret, as SARIF's `endColumn` is. The location is the secret's, not the whole match's: for a private key, the body, starting the line after `-----BEGIN`.
- **Go's regexp is RE2:** matching is linear in the input, so a user's custom rule cannot cause catastrophic backtracking (ReDoS) on a crafted file. This is a reason Go suits the tool, and custom rules are compiled with the same engine.
- **Secret group.** The regex matches context (`password\s*=\s*"(...)"`), and only the group named `secret` is the secret: entropy is measured on it, it is masked, and its position gives the column. A pattern may name several alternatives `secret` (quoted with `"`, with `'`, or bare), and the first that took part in the match is used. The built-in rules are listed in [rules.md](rules.md), generated from the code.

## False-positive filtering

Filters run in the detector, after a rule matches and before the allowlist (`internal/filter`). Each is a separate function with its own table of cases. A dropped candidate is not thrown away: it is kept with `filtered_by` naming the filter and the reason (`placeholder: contains "changeme"`), counted in the summary (`7 filtered as not secrets`), listed by `--report-allowed`, and reported again by `--no-filters`, so the filters can be audited.

The rule for every filter: **dropping a real secret is worse than reporting a false one.** A false positive costs a reviewer a minute; a false negative is a leaked credential nobody looks at. So each filter needs a strong signal, not a hint, and a property test feeds every filter 70,000 random values in real token shapes (GitHub, AWS, Slack, base64, generated passwords, and values full of `< > $ { } ( ) % + /`) and fails if any is dropped. Run over twelve seeds (840,000 values) while tuning, it rejected four first drafts:

- A placeholder word list matched case-insensitively (`xxxx`, `dummy`) dropped random tokens that spelled the word by chance (`c5PdummY1O`, `xXxX`). Words now count only at a word start and in one case (`dummy`, `DUMMY`, `Dummy`, `myDummy`), and `xxxx` left the list: the repeated-character check covers `xxxxxxxx` placeholders.
- Template detection by single characters (`<`, `%s`) dropped random passwords; a template must now be the whole value (`<your-key>`, `${VAR}`, `{{ .x }}`, `%(name)s`).
- "Starts with `+`" as a sign of code dropped one base64 secret in 64.
- A repeated-pattern check dropped `hunter2hunter2`, which is a real (weak) password. It was removed rather than tuned.

The filters:

- **Placeholder** (every rule). The word `example` (AWS's published sample keys end in `EXAMPLE`), a whole-value template, and one character making up half the value (`ghp_xxxx...`, `********`). Format rules stop there: their values are long and random, and a word list would drop a real token now and then. Generic rules also drop placeholder words (`changeme`, `your_`, `_here`, `dummy`, `redacted`, `placeholder`, ...), whole-value dummies (`password`, `P@ssw0rd`, `12345678`) and keyboard or counting runs (`qwerty`, `abcdefgh`).
- **Entropy** (rules with a minimum). Shannon entropy of the secret in bits per character, H = −Σ pᵢ log₂ pᵢ. Only `generic-secret` sets one, 2.0: it drops `aabbaabbcc` (1.5) and keeps `Lab9Lab9Lab9Lab9` (2.0) and `hunter2hunter2` (2.8), which are weak passwords but passwords. Format rules need no minimum (a prefix and a fixed length already say what the value is). Custom rules can set `entropy:`.
- **Identifier** (generic rules). The value is the variable's own name (`credential=credential`; `AWSSecretAccessKey = "aws-secret-access-key"` after removing case and punctuation), or a fragment of string concatenation (`"TOKEN="+token+"\n"` makes the quotes look like a quoted value, `+token+`). The fragment must be the whole value: `+`, a name starting in lowercase with no digits, then `+` or `(`. A value made of words is kept: `my-super-secret-key` is a weak secret, not a name.
- **Keyword context** is part of the generic rules' patterns, not a separate filter: they only fire when the name before the value contains a secret word (`password`, `secret`, `token`, `key`, `credential`), and never on a value starting with `$`, `<` or `{` (an environment variable or template).
- **Inline allow.** A match is allowed when any line it spans contains `gitleakguard:allow` (any comment syntax; for a private key, the `BEGIN` line or the line after the closing quote counts). It applies with `--no-filters` too, and in history scans to the line as committed: reported and allowed copies of a secret are de-duplicated apart, so a secret first committed with the comment and later re-added without it is still reported.
- **Allowlists** from the config file, by path, rule, secret pattern or fingerprint (Configuration below). They are checked last, so a filtered candidate is reported as filtered, not as allowed.

On the generated corpus (17 secrets, 22 look-alikes) the scan reports 17 findings, all real: precision 1.00 and recall 1.00 (`TestCorpusPrecisionAndRecall`). Seven look-alikes match a pattern and are filtered; the other 15 never match. On this repository the file scan and the full history scan both report nothing; the filters drop 16 matches in the files (rule-ID constants, test values, code fragments) and the config allows the WebGuard lab password and one test value committed before inline comments existed. The corpus was written alongside the rules, so these numbers show the filters do what they are designed to do; they are not an estimate of precision on code in general. Milestone 7 measures a larger public repository.

## Configuration

`.gitleakguard.yml` adds rules, disables or overrides built-in ones and lists allowlist entries; the format and every validation error are in [config.md](config.md). Decisions:

- **Strict.** Unknown keys (`KnownFields`), unknown rule IDs and severities, invalid regexes are errors with their location, all reported at once, exit code 2. A misspelt `allow` key that silently did nothing, or a misspelt rule ID in `disable` that left the rule on, is worse than a failed run.
- **Every allowlist entry needs a reason,** and at least one of paths, secrets or fingerprints; turning a rule off everywhere is `disable`, which is visible as such.
- **Allowed findings are marked, not dropped,** so they are counted in the summary and listed by `--report-allowed`. An allowlist that waves through 400 findings should be visible.
- **Secret regexes need the full secret,** so the allowlist runs inside the detector, before masking; it gets the same rule ID, path, secret and fingerprint the finding will have.

## Masking

`internal/mask` is the only place a full secret exists after matching. `mask.Secret(s)` keeps the first 4 characters and appends `****`; for short values it keeps fewer, never more than a quarter of the value (a 12-character password shows 3), and values under 8 characters show none. The `Finding` model holds only the masked form, so a reporter cannot print what it never receives. Tests apply every built-in rule to its corpus examples and check that no output format contains the generated secret.

## Fingerprints and de-duplication

- **Fingerprint** (stable ID for allowlists and SARIF `partialFingerprints`). For format rules (AWS, GitHub, Slack, private keys) it is `rule ID : path : first 16 hex characters of SHA-256(secret)`: it survives line moves and identifies the same secret across runs, and confirming a guess against it is infeasible because these secrets are long random strings. For generic rules the value may be a weak, human-chosen password, whose hash anyone could confirm by guessing (a public salt or truncation does not change that), so the fingerprint uses `rule ID : path : line number` instead. It is less stable, but a published report never helps confirm a password.
- **De-duplication across commits:** only added lines are scanned, so a secret that stays in a file across 200 commits is seen once anyway. When the same secret is added to the same file again (deleted and restored, reverted, cherry-picked), it is still one finding, reported at the earliest commit, with `commits` counting every commit that added it. The key is (rule, path, SHA-256 of the secret); it is held in memory only (`Finding.Key`, never serialised). The same secret in another file is another finding: each copy needs removing.

## Output and exit codes

`--format` picks the format and `--output FILE` the destination (standard output by default). The summary and warnings always go to standard error, so a report piped to another program is never mixed with them, and the exit code is the same in every format. Allowed and filtered matches are left out unless `--report-allowed` is given. All three are written by `internal/report` from one model, so they cannot disagree, and a test renders every format for the corpus (files and history, with and without allowed matches) and fails if any output contains a secret or its last eight characters.

- **Text** (default): one line per finding, most severe first: `path:line:column`, severity, rule, masked secret, for history findings the commit and date, and for an allowed or filtered match the reason. Control and bidirectional formatting characters in paths and reasons are replaced with `?`, so a file name cannot send escape sequences to the terminal or display as a different name (U+202E reverses the text after it).
- **JSON:** the `Report` model (`pkg/models`), described by [report.schema.json](report.schema.json) (JSON Schema 2020-12). `schema_version` is 1; it changes only when a field is removed or changes meaning, so new fields can be added without breaking readers. Every object in the schema forbids unknown properties, and a test validates real reports against it, so the code and the schema cannot drift apart.
- **SARIF 2.1.0**, for GitHub code scanning and other SARIF viewers. One run:

| SARIF | From |
|---|---|
| `tool.driver` | name, version, `semanticVersion` (release builds), information URI |
| `tool.driver.rules[]` | every rule that ran, built-in and custom: `id`, a PascalCase `name`, descriptions, help text (rotate first, then remove; how to allow), `helpUri` (built-in rules), `defaultConfiguration.level`, and `properties`: `tags`, `precision` (high for format rules, medium for generic ones) and GitHub's `security-severity` (critical 9.5, high 8.0, medium 5.5, low 3.0) |
| `results[]` | `ruleId` and `ruleIndex`; `level` error for critical and high, warning for medium, note for low; a message with the masked secret; one physical location: the path as a relative URI (percent-encoded, forward slashes) against `%SRCROOT%`, and the region with start and end line and column |
| `partialFingerprints` | `gitleakguard/v1`: the finding's fingerprint. GitHub matches alerts across runs by it, so a format-rule finding keeps its alert when lines move above it |
| `columnKind` | `unicodeCodePoints`: columns count characters, not SARIF's default UTF-16 code units |
| result `properties` | severity, entropy; for history findings the commit SHA, date, author name and the number of commits that added it (no email address) |
| `suppressions` | with `--report-allowed` only: `inSource` for an inline comment, `external` for the config or a filter, with the reason as justification |
| `invocations[].toolExecutionNotifications` | scan warnings |

Tests validate the SARIF for the corpus (files and history, with and without suppressed results) against the official SARIF 2.1.0 schema from OASIS (errata 01), vendored unchanged in `internal/report/testdata/` and pinned by SHA-256. The schema is written in JSON Schema draft-04, and the validator (`github.com/google/jsonschema-go`, used by tests only) reads draft-07 and later, so the test translates the two root keywords that differ (`$schema`, and `id` to `$id`); another test walks the schema and fails if it ever uses a keyword whose meaning changed between the drafts, and a negative test checks that the validator rejects an invalid level and a zero line. The SARIF for the generated corpus is also a golden file (`internal/report/testdata/corpus.sarif`); a change to the output shows up as a diff in review. A history finding's location is the file as it was in that commit, which may no longer exist; the message says so, and its properties carry the commit.

| Code | Meaning |
|---|---|
| 0 | No findings (or all allowed) |
| 1 | Findings |
| 2 | Usage error: bad flags, invalid config, not a git repository for `--history` |
| 3 | Scan error: unreadable path, git failed |

## Test corpus

The corpus is generated, not committed: `internal/corpus` builds credential-shaped values from parts at test time (`"AKIA" + randomUpper(16)` from a fixed seed), writes files into a temporary directory, and returns the expected findings. Committing literal fake tokens would make this repository trip GitHub push protection, other scanners, and GitLeakGuard itself when it runs on this repository in CI; and a value that merely looks fake could still be someone's real key. Generated values are random, so they match no real account, and provider formats with checksums (GitHub tokens end in a CRC32) are generated with invalid checksums where a scanner would otherwise treat them as live.

Every positive has look-alikes that must not match, in the same files: the AWS documentation example key, placeholders, a SHA-1 commit hash next to the word `token`, UUIDs, base64 image data, `password = os.environ["PASSWORD"]`.

## Windows

Developed on Windows: paths are reported with forward slashes (as SARIF and git expect), CRLF line endings are handled when counting lines and columns, and the walker treats paths case-insensitively only where the filesystem does.

## Dependencies

| Module | Why |
|---|---|
| github.com/spf13/cobra | CLI (same as NetRecon) |
| gopkg.in/yaml.v3 | Config file |
| standard library | Everything else: regexp, filepath, os/exec, encoding/json |

| github.com/google/jsonschema-go | Tests only: validates JSON reports against docs/report.schema.json and SARIF against the official schema (vendored in internal/report/testdata/). Not linked into the binary |

## Distribution

- **Release archives** for Linux, Windows and macOS (amd64, arm64) are built by GoReleaser and published with checksums by `.github/workflows/gitleakguard-release.yml` when a `gitleakguard/v*` tag is pushed, as for the other tools in this repository (OSS GoReleaser cannot read prefixed tags, so it builds in snapshot mode and `gh release create` publishes).
- **GitHub Action** (`action.yml`, composite): builds from source at the pinned ref, so there is no separate binary to trust; scans once with `--sarif`, so the log shows readable findings and code scanning gets SARIF from the same run; uploads with `github/codeql-action/upload-sarif` except for pull requests from forks (their token cannot write security events); then fails the job on findings, after the upload, so alerts appear even when the job fails. Inputs reach the shell as environment variables, never interpolated into the script, so a path or argument cannot inject shell code; argument splitting runs with globbing off, so `--exclude *.env` reaches GitLeakGuard as written.
- **SARIF locations from the repository root.** Code scanning reads URIs as repository paths, so when the scan root is inside a Git work tree, SARIF paths get the root's path in the repository as a prefix (`git rev-parse --show-prefix`): scanning `netrecon/` reports `netrecon/cmd/main.go`. Text and JSON keep paths relative to the scan root.
- **Pre-commit hook** (`hooks/pre-commit`, POSIX sh, also under Git for Windows): `scan --staged`. It fails closed: a missing binary or a failed scan refuses the commit, because a check that silently stops running is worse than none. The repository root's `.pre-commit-hooks.yaml` offers it to the pre-commit framework as a `system` hook (the framework cannot build a Go module from a monorepo subfolder). CI runs the hook on Linux and Windows against a real repository: a staged secret is refused, a clean commit and an inline allow pass, a missing binary refuses.
- **Docker image:** Alpine with git, not distroless like the other tools' images, because history and staged scans and git's file list need git. It runs as UID 65532 and sets `safe.directory=*` for that user only: a mounted repository belongs to the host's user, and the ownership check protects against repository config running programs, which GitLeakGuard disables on every git call anyway. The repository can be mounted read-only (git runs without optional locks). CI builds the image and checks that it runs as non-root and finds a deleted secret in history on a read-only mount.
