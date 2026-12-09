# WebGuard

Passive web security configuration scanner, written in Python. WebGuard fetches a site the way a browser would, inspects its security headers, cookies, redirects and TLS certificate, checks two well-known exposed files, and grades the result from A to F, with remediation advice and OWASP ASVS 5.0 references for every finding.

> **Status: in development (milestone 2: CLI, scope enforcement, HTTP client and security header checks).** The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

## Responsible use

WebGuard sends a small, fixed set of ordinary requests and no attack payloads, but it is still a scanner. Every run needs a scope file, and redirects to hosts outside that scope are recorded, never followed. Only scan sites you own or have written permission to test, such as the Docker lab in `lab/`.

## Usage (so far)

```powershell
cd webguard
uv sync
copy configs\scope.example.yaml scope.yaml   # then list only sites you may test
uv run webguard scan http://localhost:3000/ -s scope.yaml -o reports\local.json
```

The redirect chain, final response and findings (most severe first) go to the terminal (stderr); the JSON report goes to stdout or `-o`.

Checks so far: HSTS, Content-Security-Policy (including `<meta>` policies), X-Content-Type-Options, clickjacking protection, Referrer-Policy and Permissions-Policy. Each finding has an ID, severity, evidence, remediation and OWASP ASVS 5.0 / Top 10 2025 references. Options: `--timeout` (10 s per request), `--delay` (0.5 s between requests), `--user-agent`.

| Exit code | Meaning |
|---|---|
| 0 | Scan finished |
| 2 | Usage or scope error; nothing was sent |
| 3 | Target unreachable |

## Development

Needs [uv](https://docs.astral.sh/uv/) (`winget install astral-sh.uv`). uv creates `.venv` with Python 3.12 and installs the locked dependencies; nothing is installed globally.

```powershell
cd webguard
uv sync
uv run webguard --version
uv run pytest
```

With [just](https://github.com/casey/just): `just check` runs everything CI runs (ruff, ruff format, mypy, pytest).

## License

MIT, see [LICENSE](LICENSE).
