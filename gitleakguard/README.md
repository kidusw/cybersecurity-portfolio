# GitLeakGuard

Secret scanner, written in Go. GitLeakGuard finds exposed credentials (API keys, tokens, private keys, passwords in connection strings) in files and in Git history, masks them in every output, and fails CI with SARIF results that GitHub code scanning shows in the Security tab.

> **Status: in development (milestone 3: custom rules and allowlists).** Git history, false-positive filters and SARIF are the next milestones. The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

## Usage

```powershell
gitleakguard scan                       # the current directory
gitleakguard scan .\service --exclude 'testdata/**'
gitleakguard rules                      # list the detection rules
```

Output is one line per finding, with the secret masked (here, part of a scan of the generated test corpus):

```text
.env:4:19  high      aws-access-key-id         AKIA****
.env:5:23  critical  aws-secret-access-key     PGxr****
deploy/id_rsa:2:1  critical  private-key               Aiu7****
src/app.py:7:37  high      connection-string         lnqr****
...
24 findings (11 critical, 5 high, 8 medium) in 13 files (5.3 KiB), 5ms, ignore rules: gitignore
```

Findings go to standard output and the summary to standard error. Exit codes: 0 nothing found, 1 findings, 2 bad usage, 3 scan error.

Inside a Git work tree the files scanned are the ones git lists (tracked, plus untracked files that are not ignored). `--no-git-ignore` scans ignored files too; `--max-file-size` (default 1 MiB) and binary detection skip the rest. The 13 built-in rules (AWS, GitHub, GitLab, Slack, Stripe, Google, private keys including PuTTY, JWTs, passwords in connection URLs and in assignments) are listed in [docs/rules.md](docs/rules.md).

Settings live in `.gitleakguard.yml` in the scanned directory (or `--config FILE`): custom rules, disabled or re-graded built-in rules, and allowlist entries by path, rule, secret pattern or fingerprint, each with a required reason. The file is validated strictly; see [docs/config.md](docs/config.md).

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
