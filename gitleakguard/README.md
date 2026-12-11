# GitLeakGuard

Secret scanner, written in Go. GitLeakGuard finds exposed credentials (API keys, tokens, private keys, passwords in connection strings) in files and in Git history, masks them in every output, and fails CI with SARIF results that GitHub code scanning shows in the Security tab.

> **Status: in development (milestone 1: test corpus and file walk; no scanning rules yet).** The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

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
