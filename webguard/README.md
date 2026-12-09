# WebGuard

Passive web security configuration scanner, written in Python. WebGuard fetches a site the way a browser would, inspects its security headers, cookies, redirects and TLS certificate, checks two well-known exposed files, and grades the result from A to F, with remediation advice and OWASP ASVS 5.0 references for every finding.

> **Status: in development (milestone 5: all v1.0 checks, scoring and fix snippets are in; the HTML report and Docker lab are still to come).** The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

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

Checks so far:

- **Headers:** HSTS, Content-Security-Policy (including `<meta>` policies), X-Content-Type-Options, clickjacking protection, Referrer-Policy, Permissions-Policy.
- **Cookies:** Secure, HttpOnly (session-like names), SameSite, `__Host-`/`__Secure-` prefixes. Cookie values never appear in reports.
- **Transport:** whether the site is available over HTTPS at all, and whether plain HTTP redirects to HTTPS.
- **TLS:** expiry, hostname, chain trust, self-signed certificates, key size, SHA-1/MD5 signatures, and whether TLS 1.0/1.1 are still accepted.
- **Disclosure:** version numbers in `Server` / `X-Powered-By`-style headers, directory listings, and stack traces or debug pages (using one request to a random path that should not exist).
- **Exposed files:** one request each to `/.git/HEAD` and `/.env`. The content must really match (sites that answer every path with their home page are not flagged), and `.env` values are masked.

Every scan ends with a 0–100 score and an A–F grade (any critical finding means F), and every finding comes with nginx and Apache configuration snippets that fix it. The full list of finding IDs, with severities, references and snippets, is in [docs/findings.md](docs/findings.md).

Requests per scan: the page and its redirects, the `http://` version of an `https://` target, one random missing page, `/.git/HEAD` and `/.env`, plus four TLS handshakes. No crawling, no attack payloads. Each finding has an ID, severity, evidence, remediation and OWASP ASVS 5.0 / Top 10 2025 references. Options: `--timeout` (10 s per request), `--delay` (0.5 s between requests), `--user-agent`, and `--fail-on <severity>` to fail a CI job when any finding is at least that severe:

```powershell
uv run webguard scan https://staging.example.test --fail-on high -o report.json
```

| Exit code | Meaning |
|---|---|
| 0 | Scan finished |
| 1 | `--fail-on` threshold met (the report is still written) |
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
