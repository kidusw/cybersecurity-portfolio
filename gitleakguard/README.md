# GitLeakGuard

Secret scanner, written in Go. GitLeakGuard finds exposed credentials (API keys, tokens, private keys, passwords in connection strings) in files and in Git history, masks them in every output, and fails CI with SARIF results that GitHub code scanning shows in the Security tab.

> **Status: in development (milestone 7: GitHub Action, pre-commit hook, releases).** The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

## Install

- **Release archive** (Linux, Windows, macOS; amd64 and arm64) from the [releases page](https://github.com/kidusw/cybersecurity-portfolio/releases?q=gitleakguard): unpack `gitleakguard` onto your PATH, after checking the archive against `checksums.txt`.
- **With Go 1.27+:** `go install github.com/kidusw/cybersecurity-portfolio/gitleakguard/cmd/gitleakguard@latest`
- **Docker:** `docker build -t gitleakguard .` in this folder, then `docker run --rm -v "$PWD:/repo:ro" gitleakguard scan /repo`. The image is Alpine with git (history scans need it), running as a non-root user.

## Usage

```powershell
gitleakguard scan                       # the current directory
gitleakguard scan .\service --exclude 'testdata/**'
gitleakguard scan --history            # every commit reachable from HEAD
gitleakguard scan --history --all --since 2026-01-01
gitleakguard scan --staged              # what the next commit would add
gitleakguard scan -f sarif -o results.sarif   # for GitHub code scanning
gitleakguard scan -f json | jq '.findings[].location'
gitleakguard rules                      # list the detection rules
```

Output is one line per finding, with the secret masked (here, part of a scan of the generated test corpus):

```text
.env:4:19  high      aws-access-key-id         AKIA****
.env:5:23  critical  aws-secret-access-key     PGxr****
deploy/id_rsa:2:1  critical  private-key               Aiu7****
src/app.py:7:37  high      connection-string         lnqr****
...
17 findings (9 critical, 4 high, 4 medium) in 13 files (5.3 KiB), 4ms, ignore rules: gitignore; 7 filtered as not secrets
```

Findings go to standard output (or `--output FILE`) and the summary to standard error. `--format json` writes a versioned report described by [docs/report.schema.json](docs/report.schema.json); `--format sarif` writes SARIF 2.1.0, which GitHub code scanning shows as alerts with the rule's severity, tracked across runs by fingerprint. Exit codes, in every format: 0 nothing found, 1 findings, 2 bad usage, 3 scan error.

Inside a Git work tree the files scanned are the ones git lists (tracked, plus untracked files that are not ignored). `--no-git-ignore` scans ignored files too; `--max-file-size` (default 1 MiB) and binary detection skip the rest. The 13 built-in rules (AWS, GitHub, GitLab, Slack, Stripe, Google, private keys including PuTTY, JWTs, passwords in connection URLs and in assignments) are listed in [docs/rules.md](docs/rules.md).

`--history` scans the lines each commit added instead of the files on disk, so it finds secrets that were committed and later deleted: they stay in the repository until its history is rewritten, and anyone with a clone has them. Each secret is reported once, at the commit that first added it (`commit 1a2b3c4d5e6f 2026-01-02 (+1 later)` when it was added again later). A secret committed on a branch and merged is reported at the branch commit; one introduced while resolving a merge conflict is reported at the merge. `--branch` and `--all` choose what to scan, `--since` and `--max-commits` limit it.

Matches that are not secrets are filtered out and counted: placeholders (`changeme`, `your_token_here`, AWS's `...EXAMPLE` keys, `${VAR}`), values with too little entropy, and a variable's own name or a piece of code where a value was expected. `--report-allowed` lists them with the reason and `--no-filters` reports them. The filters are tuned to never drop a random real token (design.md explains how that is tested). To allow a known test value, add `gitleakguard:allow` to its line:

```go
const fixture = "..." // gitleakguard:allow revoked token used by the parser tests
```

`--staged` scans only the lines staged for the next commit, which is what a pre-commit hook needs: it stops a secret before it enters the history at all.

Settings live in `.gitleakguard.yml` in the scanned directory (or `--config FILE`): custom rules, disabled or re-graded built-in rules, and allowlist entries by path, rule, secret pattern or fingerprint, each with a required reason. The file is validated strictly; see [docs/config.md](docs/config.md).

## In CI: the GitHub Action

```yaml
jobs:
  secrets:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write   # upload SARIF to code scanning
    steps:
      - uses: actions/checkout@v7
      - uses: kidusw/cybersecurity-portfolio/gitleakguard@gitleakguard/v1.0.0
        with:
          path: .              # history: true scans every commit (checkout with fetch-depth: 0)
```

The action builds GitLeakGuard from source at the pinned tag, prints the findings (masked) to the log and the job summary, uploads SARIF to GitHub code scanning (alerts in the Security tab, tracked across runs by fingerprint; skipped for pull requests from forks, which cannot write security events), and fails the job if anything was found. Inputs: `path`, `history`, `config`, `args` (more scan flags), `upload-sarif`, `category`, `fail-on-findings`; outputs: `findings`, `sarif-file`. When a folder of the repository is scanned, SARIF locations are still relative to the repository root, as code scanning needs.

## Before commit: the pre-commit hook

[hooks/pre-commit](hooks/pre-commit) runs `gitleakguard scan --staged` and refuses the commit if the staged changes add a credential. Copy it to `.git/hooks/pre-commit` (or point `core.hooksPath` at a folder holding it); on Linux and macOS it must be executable (`chmod +x .git/hooks/pre-commit`), or git skips it with only a hint. It fails closed: if gitleakguard is missing or the scan fails, the commit is refused too. With the [pre-commit](https://pre-commit.com) framework, the repository root provides a hook (`language: system`, so the binary must be on PATH):

```yaml
repos:
  - repo: https://github.com/kidusw/cybersecurity-portfolio
    rev: gitleakguard/v1.0.0
    hooks:
      - id: gitleakguard
```

`git commit --no-verify` skips the hook, for the rare case where a finding is known not to be a secret and has no allow comment yet.

## Principles

- **A found secret is never printed in full:** at most the first 4 characters, then `****`, in the terminal, JSON, SARIF and logs alike.
- **Nothing leaves the machine:** no network calls, no checking credentials against their providers.
- **The scanned repository cannot make git run code:** external diff drivers, textconv filters and hooks are disabled on every git call.
- **No real or committed credentials in tests:** the test corpus is generated at test time.

## Development

Needs Go 1.27 or newer. Git is needed for history scanning and its tests.

```powershell
cd gitleakguard
go build ./...
go run ./cmd/gitleakguard --version
go test ./...
```

With [just](https://github.com/casey/just): `just check` runs go vet, golangci-lint and the tests; `just test-race` adds the race detector (needs cgo, so gcc on Windows; CI always runs it).

## License

MIT, see [LICENSE](LICENSE).
