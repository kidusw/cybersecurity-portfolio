# GitLeakGuard v1.0 — Project Plan

GitLeakGuard is a Go CLI that finds exposed credentials in files and in Git history, masks them in all output, and fails CI with SARIF 2.1.0 results that GitHub code scanning shows in the Security tab. Target: v1.0 in about three weeks at 8–12 hours a week, developed natively on Windows, tested on Linux and Windows in CI. It lives in the `gitleakguard/` folder of the cybersecurity-portfolio monorepo.

## Scope

In scope for v1.0: scanning a directory tree and a Git repository's history; built-in rules for common credential formats; custom rules and allowlists in YAML; false-positive filtering (entropy, keywords, placeholders, inline allow comments); terminal, JSON and SARIF output; exit codes for CI; a composite GitHub Action and a pre-commit hook; CI integration for the other tools in this repository.

Out of scope for v1.0: checking whether a found credential is live (that means sending it to the provider: a network call with someone else's secret), scanning container images or archives, remediation (rewriting history), a server or UI.

## Safety and privacy rules (built in, not optional)

- **A secret is never printed in full.** Every output (terminal, JSON, SARIF, logs, error messages) shows the first 4 characters followed by `****`, fewer for short values (never more than a quarter of the secret). Masking happens where a finding is created, so the full value never reaches a report model.
- **Nothing leaves the machine.** No network access at all: no verification calls, no telemetry, no rule downloads. Tests fail if a test opens a non-loopback connection.
- **Git is never asked to run code from the scanned repository.** Repository config can name programs (external diff drivers, textconv filters, fsmonitor hooks); GitLeakGuard disables all of them on every git call (design.md).
- **The test corpus holds no real credentials, and none are committed in secret shape at all.** Credential-shaped test values are assembled at test time from parts by a generator, so this repository does not trip GitHub push protection or other scanners, including GitLeakGuard itself when it scans this repository in CI.

## Architecture

```
cmd/gitleakguard (Cobra CLI: scan, rules, version)
      |
internal/config     -> flags + .gitleakguard.yml: custom rules, allowlists, excludes
      |
internal/source     -> what to read:  files.go  (directory walk: .gitignore, excludes, binary and size limits)
      |                               history.go (git log -p stream: commit, author, date, path, added lines)
      |
internal/detect     -> rules (built-in + custom), keyword prefilter, regex match, secret group
      |
internal/filter     -> entropy, placeholders, keyword context, inline gitleakguard:allow, allowlists
      |
internal/dedupe     -> one finding per secret per location across commits
      |
internal/report     -> text.go, json.go, sarif.go
      |
pkg/models          -> Rule, Finding, Location, Commit, Severity, Report
internal/mask       -> the only code that sees a full secret after matching
```

Sources produce fragments (a file's text, or the lines a commit added to a file), the detector turns fragments into candidate matches, filters drop false positives, de-duplication merges repeats, and reporters render. Each stage is a small package with table-driven tests.

## Core data models (pkg/models)

- `Severity` (`critical`, `high`, `medium`, `low`)
- `Rule{ID, Description, Severity, Regex, SecretGroup, Keywords, Entropy, Tags}`
- `Location{Path, StartLine, EndLine, StartColumn, EndColumn}`
- `Commit{SHA, Author, Email, Date, Message}` (history findings only)
- `Finding{RuleID, Description, Severity, Masked, Fingerprint, Location, Commit *Commit, Entropy}`
- `Report{Tool, Version, StartedAt, Target, Mode, Findings, Stats}`

## Milestones

| # | Milestone | Deliverables | Done when | Tag |
|---|---|---|---|---|
| 0 | Setup | `go mod init github.com/kidusw/cybersecurity-portfolio/gitleakguard`; cmd/internal/pkg layout; Cobra root with `--version`; `internal/mask` (the masking rule, first, because every later stage depends on it); models skeleton; `.golangci.yml`; justfile; `.github/workflows/gitleakguard.yml` (gofmt, vet, golangci-lint, `go test -race` on Linux and Windows); `docs/PLAN.md`, `docs/design.md` | CI green on the skeleton | |
| 1 | Test corpus + traversal | Corpus generator: fake AWS-shaped keys, GitHub and Slack tokens, PEM private keys, connection strings with passwords, generic `password =` assignments, and look-alikes that must not match (documentation examples, placeholders, hashes, UUIDs, base64 images). Directory walker: honours `.gitignore` and `--exclude` globs, skips binary files (NUL in the first 8 KiB) and files over `--max-file-size` (default 1 MiB), never follows symlinks out of the tree | Walker tests on a generated tree with ignored, binary, large and symlinked files; ignore behaviour checked against `git check-ignore` | |
| 2 | Rule engine | Built-in rules (ID, description, severity, regex, secret group, keywords) for AWS access key ID and secret, GitHub tokens (classic and fine-grained), GitLab, Slack tokens and webhooks, Stripe, Google API key, private keys (PEM, OpenSSH, PuTTY), JWT, connection strings with credentials, generic assignments; keyword prefilter before regex; `scan PATH` prints masked findings; exit code 1 when findings | Every positive corpus item found with the right rule and line; every look-alike not found; masking tested on every rule | gitleakguard/v0.1.0 |
| 3 | Custom rules + allowlists | `.gitleakguard.yml` (or `--config`): add rules, disable or override built-ins, allowlists by path glob, regex, rule ID or fingerprint; strict validation (unknown keys and invalid regexes are errors that name the key) | Config tests: custom rule fires, disabled rule does not, each allowlist kind suppresses exactly what it names | |
| 4 | Git history | `scan --history`: stream `git log -p` with commit, author, date; scan only added lines; `--since`, `--branch`, `--max-commits`; de-duplicate one secret seen in many commits (report the commit that introduced it, count the others) | Tests build real repositories in temp dirs (commit, delete, re-add, rename, merge) and check which commit each finding names | |
| 5 | False-positive filtering | Shannon entropy threshold per rule; keyword context for generic rules; placeholder detection (`xxxx`, `changeme`, `example`, `<your-key>`, `${VAR}`, repeated characters); inline `gitleakguard:allow` comments; `--report-allowed` to show what was suppressed and why | Look-alike corpus produces zero findings; precision and recall on the corpus reported by a benchmark test | gitleakguard/v0.2.0 |
| 6 | SARIF 2.1.0 | `--format sarif`: rules as `reportingDescriptor`s, results with physical locations, `partialFingerprints` for stable alert tracking, masked snippets only; JSON report with a versioned schema | SARIF output validated against the official 2.1.0 JSON schema in tests (schema vendored in `testdata/`); golden-file test | gitleakguard/v0.3.0 |
| 7 | CI integration + release | Composite GitHub Action (`action.yml`) that scans and uploads SARIF; pre-commit hook (staged changes only); the action added to the CI of NetRecon, WebGuard and PacketScope; GoReleaser archives for Linux, Windows and macOS and the release workflow; Dockerfile (distroless, non-root); README with a screenshot of a finding in the GitHub Security tab; benchmark against the corpus (files per second, precision, recall) | Every v1.0 checklist item ticked | gitleakguard/v1.0.0 |

Each milestone ends with gofmt, go vet, golangci-lint and `go test -race` passing locally and in CI.

## Limits (to be measured and documented, not hidden)

- Speed: to be measured at milestones 2 and 4 (files per second, commits per second) on this repository and a larger public one.
- Pattern matching finds credentials with a recognisable shape or context. A password with no telling name around it is not findable by any scanner of this kind; the README will say so.
- Filters judge one value at a time, so they trade a little recall for precision by design: a real secret that is literally `changeme`, the variable's own name, or one character repeated is not reported. A property test (840,000 random values in real token shapes) found no other value a filter drops; `--no-filters` shows everything the patterns match.
- Precision and recall are 1.00 on the generated corpus (17 secrets, 22 look-alikes), which was written alongside the rules; a public repository is measured at milestone 7.
- History scanning reads what git can reach from the given refs; secrets in unreachable objects (after a rebase, before garbage collection), stashes and commit messages are not scanned. UTF-16 files are binary to git, so their history is not scanned (the file scan decodes them).
- Speed, measured at milestone 4 on this repository (33 commits, 497 file changes, 1.9 MiB added): `scan --history` 0.6 s, `scan` 0.2 s for 287 files. A larger public repository is benchmarked at milestone 7.

## v1.0 checklist

- [x] Cobra CLI (`scan`, `rules`, `--version`)
- [x] Masking in every output, tested per rule
- [x] Directory scanning with .gitignore, excludes, binary and size limits
- [x] Built-in rules with positive and look-alike tests
- [x] Custom rules and allowlists in `.gitleakguard.yml`
- [x] Git history scanning with de-duplication
- [x] Entropy, placeholder, keyword and inline-allow filtering
- [x] SARIF 2.1.0 validated against the schema; JSON report
- [ ] GitHub Action and pre-commit hook; used in this repository's CI
- [x] GitHub Actions CI (Linux + Windows, `-race`)
- [ ] GoReleaser release, Docker image
- [ ] README with Security-tab screenshot and benchmark

## Portfolio deliverables

- `gitleakguard/README.md` with a screenshot of a finding in the GitHub Security tab, the benchmark, and the rule list; linked from the root README.
- Write-up (after v1.0): why secret scanners produce false positives, and how entropy, keywords and placeholders trade precision for recall, with numbers from the corpus.
