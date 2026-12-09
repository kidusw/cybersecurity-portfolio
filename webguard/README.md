# WebGuard

[![webguard](https://github.com/kidusw/cybersecurity-portfolio/actions/workflows/webguard.yml/badge.svg)](https://github.com/kidusw/cybersecurity-portfolio/actions/workflows/webguard.yml)

Passive web security configuration scanner, written in Python. WebGuard fetches a site the way a browser would, inspects its security headers, cookies, redirects and TLS certificate, checks for an exposed `.git` or `.env`, and grades the result from A to F. Every finding comes with evidence, a fix, ready-to-adapt nginx and Apache configuration, and OWASP ASVS 5.0 / Top 10 2025 references.

![HTML report from a scan of the deliberately weak nginx in the Docker lab](docs/images/html-report.png)

## Features

- **Headers:** HSTS, Content-Security-Policy (several policies and `<meta>` tags, nonces, hashes and `'strict-dynamic'` read the way browsers do), X-Content-Type-Options, clickjacking protection, Referrer-Policy, Permissions-Policy.
- **Cookies:** Secure, HttpOnly (on session-like names), SameSite, `__Host-` / `__Secure-` prefixes, including cookies set during redirects.
- **Transport:** HTTPS available at all, and plain HTTP redirecting to it.
- **TLS:** expiry and not-yet-valid, hostname (RFC 6125), chain trust, self-signed certificates, key size, SHA-1/MD5 signatures, and whether TLS 1.0 and 1.1 are still accepted.
- **Disclosure:** versions in `Server` and `X-Powered-By`-style headers, directory listings, stack traces and debug pages (Python, Django, Werkzeug, Java, ASP.NET, PHP, Laravel, Rails, Node.js, SQL errors).
- **Exposed files:** `/.git/HEAD` and `/.env`, with checks against sites that answer every path with their home page. `.env` values are masked.
- **Score and grade** from 0 to 100 and A to F; any critical finding means F.
- **Reports:** JSON with a versioned [schema](docs/report-schema.md), and a single-file HTML report with no JavaScript and a strict CSP. Cookie values never appear in either.
- **CI-friendly:** `--fail-on high` exits 1 when a finding reaches that severity.
- **Scope enforcement:** nothing is sent to a host outside the scope file, redirect hops included.

All 35 finding IDs, with severities, references and fixes, are in [docs/findings.md](docs/findings.md).

## Install

From a release: download the wheel from the [releases page](https://github.com/kidusw/cybersecurity-portfolio/releases) (tags `webguard/v*`), check it against `SHA256SUMS`, and install it as a tool:

```powershell
uv tool install .\webguard-1.0.0-py3-none-any.whl
webguard --version
```

From source, with [uv](https://docs.astral.sh/uv/) (`winget install astral-sh.uv`), which creates `.venv` with Python 3.12 and the locked dependencies; nothing is installed globally:

```powershell
cd webguard
uv sync
uv run webguard --version
```

Or as a container (runs as an unprivileged user):

```powershell
docker build -t webguard webguard
docker run --rm -v "${PWD}\scope.yaml:/scope.yaml:ro" webguard scan https://staging.example.test/ -s /scope.yaml
```

## Usage

Every scan needs a scope file listing what you may scan:

```powershell
copy configs\scope.example.yaml scope.yaml   # then list only sites you own or may test
uv run webguard scan https://staging.example.test/ -s scope.yaml -o reports\staging.json
uv run webguard scan https://staging.example.test/ -s scope.yaml --format html -o reports\staging.html
uv run webguard report reports\staging.json -o reports\staging.html   # JSON -> HTML later
```

The terminal shows each request, the findings and the score:

```
200 http://172.29.0.20/  (481 bytes, 19 ms)
[probe] http://172.29.0.20/.git/HEAD -> 200
[probe] http://172.29.0.20/.env -> 200
[tls] 172.29.0.20:443: TLSv1.2 ECDHE-RSA-AES256-GCM-SHA384, NOT trusted (self-signed certificate)

Findings (19):
  CRITICAL  WG-ENV-EXPOSED           Environment file is downloadable (/.env)
  CRITICAL  WG-GIT-EXPOSED           Git repository is downloadable (/.git/)
  HIGH      WG-CSP-MISSING           Content-Security-Policy missing
  ...
Score: 0/100, grade F
```

| Option (`webguard scan`) | Default | Meaning |
|---|---|---|
| `-s`, `--scope-file` | `scope.yaml` | Allow list of hostnames, wildcards, IPs and CIDRs |
| `-o`, `--output` | stdout | Where to write the report |
| `--format` | `json` | `json` or `html` |
| `--fail-on` | off | Exit 1 if any finding is at least this severe: `critical`, `high`, `medium`, `low`, `info` |
| `--ca-file` | none | PEM file of extra CA certificates to trust (internal or lab sites) |
| `--timeout` | 10 | Seconds allowed per request |
| `--delay` | 0.5 | Minimum seconds between requests |
| `--user-agent` | `WebGuard/<version>` | User-Agent header |

Other commands: `webguard report FILE.json` renders a saved JSON report as HTML, and `webguard findings` prints the finding catalogue as Markdown.

| Exit code | Meaning |
|---|---|
| 0 | Scan finished |
| 1 | `--fail-on` threshold met (the report is still written) |
| 2 | Usage or scope error; nothing was sent |
| 3 | Target unreachable |

## How it works

```
URL + scope.yaml ─► scope check ─► fetch page (manual redirects, each hop scope-checked)
                                   ├─ http:// twin of an https:// target
                                   ├─ TLS probe: inspect, verify, TLS 1.0, TLS 1.1
                                   └─ random missing page, /.git/HEAD, /.env
                    observation ─► checks (headers, cookies, transport, tls, disclosure, exposure)
                                ─► findings ─► score + grade ─► JSON / HTML report
```

The request list is fixed: the page and its redirects, the `http://` twin, one random missing page, `/.git/HEAD` and `/.env`, plus four TLS handshakes, paced 0.5 s apart and capped at 20 requests. Nothing depends on page content, so WebGuard cannot be steered into crawling. Checks are pure functions of that observation, which keeps them fast to test (379 unit tests, no network). The design is in [docs/design.md](docs/design.md) and the threat model in [docs/threat-model.md](docs/threat-model.md). The write-up [Security headers: what each one actually defends against](../writeups/security-headers.md) explains the reasoning behind the header and CSP checks.

## Docker lab

`lab/` holds three targets on an internal Docker network (172.29.0.0/24) with nothing published on the host, plus a scanner container:

| Target | What it is | Result |
|---|---|---|
| `https://172.29.0.30/` | nginx configured with WebGuard's own fixes | 100/100, **A** (one info finding: `Server: nginx`) |
| `http://172.29.0.20/` | nginx with every misconfiguration WebGuard checks for | 0/100, **F**, 19 findings |
| `http://172.29.0.10:3000/` | OWASP Juice Shop | 42/100, **F**: no HTTPS, no CSP; its catch-all pages are correctly *not* reported as exposed files |

```powershell
cd webguard
just lab-up       # start the targets
just lab-scan     # scan all three from the WebGuard container, reports in reports/
just test-lab     # integration tests against the lab (pytest -m lab)
just lab-down     # remove everything
```

The reports from those scans are in [examples/](examples/): JSON and HTML for the [hardened](examples/lab-good.html), [weak](examples/lab-weak.html) and [Juice Shop](examples/lab-juice.html) targets. Without [just](https://github.com/casey/just), run the commands from the `justfile` directly.

## Development

```powershell
cd webguard
uv sync
uv run pytest          # unit tests; never touch the network
uv run ruff check .
uv run mypy            # strict
```

`just check` runs everything CI runs. CI (`.github/workflows/webguard.yml`) lints, type-checks and tests on Ubuntu and Windows with Python 3.12 and 3.13, builds and smoke-tests the wheel and the Docker image. Pushing a `webguard/vX.Y.Z` tag runs `webguard-release.yml`, which checks the tag against `pyproject.toml`, tests, and publishes the wheel and sdist with checksums.

## Limitations

- One URL per run; WebGuard does not crawl, so headers on other pages are not seen.
- Results reflect what the server sent to WebGuard from where it ran; CDNs and WAFs may answer other clients differently.
- Configuration only: no injection testing, no authenticated scanning.
- Detecting TLS 1.0/1.1 needs a local OpenSSL that can still offer them; where it cannot, the report says "not tested" rather than guessing.
- Remediation snippets are starting points: CSP sources, certificate paths and cookie names depend on the site.

## Responsible use

WebGuard sends a small, fixed set of ordinary requests and no attack payloads, but it is still a scanner. Every run needs a scope file, and redirects to hosts outside it are recorded, never followed. Only scan sites you own or have written permission to test, such as the Docker lab.

## License

MIT, see [LICENSE](LICENSE).
