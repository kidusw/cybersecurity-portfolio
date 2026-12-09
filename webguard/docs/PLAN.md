# WebGuard v1.0 — Project Plan

WebGuard is a Python CLI that grades a website's security configuration without attacking it. It fetches a handful of pages, inspects headers, cookies, redirects and the TLS certificate, checks for a few well-known exposed files, and writes a scored report (0–100, A–F) where every finding has an ID, severity, evidence, remediation advice and OWASP references. Target: v1.0 in about two weeks at 8–12 hours a week, developed natively on Windows, tested on Linux and Windows in CI. It lives in the `webguard/` folder of the cybersecurity-portfolio monorepo, next to NetRecon.

## Scope

In scope for v1.0: HTTP(S) fetch with redirect-chain recording, security header analysis (HSTS, CSP, X-Content-Type-Options, framing, Referrer-Policy, Permissions-Policy), cookie flags, TLS certificate and protocol checks, HTTP→HTTPS redirect, information disclosure (Server, X-Powered-By, verbose errors, directory listing), exposed `/.git/HEAD` and `/.env`, scoring, nginx/Apache remediation snippets, JSON and HTML reports, scope enforcement, Docker lab, CI.

Out of scope for v1.0: crawling, fuzzing, injection payloads, authentication, brute-forcing paths, JavaScript rendering, any exploitation. WebGuard reads what a normal browser visit would show plus two fixed file paths; it never sends attack input.

## Safety rules (built in, not optional)

- Every run needs a scope file (`scope.yaml`) listing allowed hostnames and IP/CIDR ranges. The target is checked before the first request, and **every redirect hop is checked before it is followed**: a redirect to an out-of-scope host is recorded in the report, never fetched.
- A fixed, small request budget per target (about 6 requests: the page, its `http://` twin, a missing-page probe, `/.git/HEAD`, `/.env`, plus redirect hops, capped at 10) and a minimum delay between requests (default 500 ms).
- Honest User-Agent (`WebGuard/<version> (+https://github.com/kidusw/cybersecurity-portfolio)`), 10 s timeout, 1 MiB response-body cap.
- Response bodies are never stored whole: evidence is a short, sanitized excerpt, and anything that looks like a secret (in `.env`) is masked before it reaches a report.
- Only scan the local Docker lab, sites you own, or systems you have written permission to test.

## Architecture

```
webguard (Typer CLI)
      |
config / scope         -> flags + YAML, scope check (hostnames, IPs, CIDRs)
      |
fetch.Client           -> httpx, manual redirects (scope-checked per hop), budget, delay
      |
      +-- Observation  (redirect chain, final response, http:// twin, probe responses, TLS details)
      |
checks/                -> pure functions: Observation -> list[Finding]
  headers.py  cookies.py  tls.py  transport.py  disclosure.py  exposure.py
      |
scoring.py             -> 0-100 score + A-F grade
remediation/           -> nginx and Apache snippets per finding ID
      |
reporters/             -> json (Pydantic model_dump_json), html (Jinja2, autoescape)
      |
models.py              -> Pydantic: Finding, Severity, RedirectHop, TLSInfo, Observation, ScanReport
```

Network I/O lives only in `fetch` and `tlsprobe`; every check is a pure function over recorded data, so checks are tested with plain fixtures and `respx` mocks, never live sites.

## Folder layout (inside the monorepo)

```
cybersecurity-portfolio/
├── .github/workflows/webguard.yml   (runs only on changes under webguard/)
└── webguard/
    ├── src/webguard/{cli,config,scope,fetch,tlsprobe,models,scoring}.py
    ├── src/webguard/checks/        (headers, cookies, tls, transport, disclosure, exposure)
    ├── src/webguard/remediation/   (snippet data)
    ├── src/webguard/reporters/     (json, html + templates/)
    ├── tests/                      (unit tests per module, fixtures/)
    ├── configs/scope.example.yaml
    ├── lab/docker-compose.yml
    ├── examples/
    ├── docs/{PLAN.md,design.md,threat-model.md,findings.md}
    ├── pyproject.toml, uv.lock, .python-version
    ├── justfile
    └── README.md
```

Monorepo notes: same conventions as NetRecon. Own `pyproject.toml` and `uv.lock`; CI workflow filtered with `paths: [webguard/**]`; release tags prefixed `webguard/vX.Y.Z`; root README links the tool.

## Toolchain

Python 3.12+ (uv-managed, `.python-version` pins 3.12), uv for the venv, lockfile and builds (`uv_build` backend), httpx, Typer, Pydantic v2, BeautifulSoup4, `ssl` + `cryptography`, Jinja2, PyYAML; dev: pytest, respx, pytest-cov, Ruff (lint + format), mypy (strict). Everything installs into `webguard/.venv` via `uv sync`; nothing global.

## Milestones

| # | Milestone | Tasks | Done when | Tag |
|---|---|---|---|---|
| 0 | Setup (day 1) | `pyproject.toml` (uv), `src/webguard` package with `webguard --version`, Pydantic models skeleton, Ruff + mypy config, pytest skeleton, justfile, `.github/workflows/webguard.yml` (ruff, ruff format --check, mypy, pytest on ubuntu + windows); `docs/design.md` | CI green on the skeleton | |
| 1 | CLI + HTTP client (days 2–3) | `webguard scan URL --scope-file --timeout --delay --user-agent -o --format`; scope file loading and checks (hostname, IP, CIDR, resolved addresses); httpx client with manual redirects, per-hop scope check, budget, body cap; redirect chain recorded | Table-driven tests for scope matching; respx tests for redirect chains incl. an out-of-scope hop that is recorded but not fetched | |
| 2 | Header analysis (days 4–5) | HSTS (missing, max-age < 1 year, no includeSubDomains); CSP (missing, report-only only, `unsafe-inline`/`unsafe-eval` without nonce/hash, wildcard or `http:`/`data:` script sources, missing `object-src`/`base-uri`); X-Content-Type-Options; framing (`frame-ancestors` or X-Frame-Options); Referrer-Policy (missing or `unsafe-url`/`no-referrer-when-downgrade`); Permissions-Policy | Parser + check unit tests from header fixtures, every finding ID covered | |
| 3 | Cookies, TLS, HTTPS (days 6–7) | Cookie Secure / HttpOnly (session-like names) / SameSite / `SameSite=None` without Secure / prefixes; TLS: protocol + cipher, legacy TLS 1.0/1.1 accepted, expiry / not-yet-valid / expiring < 30 days, hostname, chain trust, self-signed, key size, signature algorithm; `http://` → `https://` redirect | Cert tests use certificates generated in-test with `cryptography`; a local TLS server fixture on 127.0.0.1 | webguard/v0.1.0 |
| 4 | Config checks (days 8–9) | Server / X-Powered-By / X-AspNet-Version disclosure (version numbers raise severity); directory listing (autoindex markup in fetched pages); one GET each to `/.git/HEAD` and `/.env` with content validation to avoid soft-404 false positives; verbose errors (stack-trace and debug-page signatures in a missing-page probe) | Fixture tests incl. soft-404 pages that must *not* trigger findings | webguard/v0.2.0 |
| 5 | Scoring + remediation (day 10) | 0–100 score with per-severity weights and per-check caps, A–F grade, critical findings cap the grade; nginx and Apache snippets per finding ID; `docs/findings.md` catalogue generated from the code | Scoring table tests; test that every finding ID has a title, references and both snippets | webguard/v0.3.0 |
| 6 | Reports + lab + release (days 11–14) | Stable JSON schema (golden test); single-file HTML report (Jinja2, autoescape, CSP, no JS); Docker lab with OWASP Juice Shop and a deliberately weak nginx; integration tests against the lab (marked, opt-in); Dockerfile; sdist/wheel build + GitHub release on tag; README with screenshot and sample reports | Every v1.0 checklist item ticked | webguard/v1.0.0 |

## Lab for demos (lab/docker-compose.yml)

An internal-only Docker network (`internal: true`, 172.29.0.0/24, distinct from NetRecon's 172.28.0.0/24) with:

- **OWASP Juice Shop** (`bkimminich/juice-shop`, port 3000): a realistic modern app with its own header and cookie choices.
- **weak nginx**: plain HTTP with no redirect, HTTPS with a self-signed certificate, TLS 1.0/1.1 enabled, `server_tokens on`, autoindex on a directory, a fake `/.git/HEAD` and a fake `/.env` with dummy values, no security headers.
- **good nginx** (same image, hardened config): the control case, expected to score A.

WebGuard runs in a container on the same network, so scans never leave the machine: `just lab-up`, `just lab-scan`, `just lab-down`.

## Windows notes

- Pure Python, no admin rights needed.
- Python's `ssl` on Windows uses the system certificate store via `ssl.create_default_context()`; tests pin their own CA, so results do not depend on the machine.
- Legacy TLS 1.0/1.1 detection needs an OpenSSL build that still allows them at a lowered security level (`@SECLEVEL=0`); where the local OpenSSL refuses outright, the check reports "not tested" instead of guessing. Documented under Limitations.

## v1.0 checklist

- [x] Typer CLI (`scan` with `--format`, `--fail-on`, `--ca-file`; `report`; `findings`)
- [x] Scope file enforcement (target and every redirect hop)
- [x] HTTP client with redirect chain, budget, delay and body cap
- [x] Security header analysis (HSTS, CSP, XCTO, framing, Referrer-Policy, Permissions-Policy)
- [x] Cookie flag analysis
- [x] TLS certificate and protocol checks
- [x] HTTP→HTTPS redirect check
- [x] Information disclosure and exposed-file checks
- [x] 0–100 score and A–F grade
- [x] nginx and Apache remediation snippets
- [x] JSON and HTML reports
- [x] Unit tests (respx, in-test certificates) + opt-in lab integration tests
- [x] Docker lab (Juice Shop, weak nginx, good nginx)
- [x] GitHub Actions CI (Linux + Windows)
- [x] README, sample reports, HTML report screenshot

## Portfolio deliverables

- `webguard/README.md` with architecture diagram, screenshot and sample reports; linked from the root README.
- `docs/findings.md`: catalogue of every finding ID with severity, rationale, references and fixes.
- Write-up [`writeups/security-headers.md`](../../writeups/security-headers.md) (done): what each header actually defends against, and why a strict CSP is the hardest one to get right.
