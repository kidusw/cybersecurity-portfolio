# WebGuard — Design

This document describes how WebGuard v1.0 is built and why. The schedule and checklist live in [PLAN.md](PLAN.md).

## Goals

1. Tell a site owner, in one run, which browser-facing security controls are missing or misconfigured, and exactly how to fix each one.
2. Be safe to point at production: a fixed, tiny number of ordinary requests, no attack payloads, no crawling.
3. Produce a score and grade a person can track over time, and JSON a pipeline can gate on.
4. Make out-of-scope scanning hard to do by accident, including through redirects.

Non-goals for v1.0: crawling, fuzzing, injection testing, authenticated scans, JavaScript execution, exploitation.

## Pipeline

```
URL + flags + scope.yaml
      │
      ▼
 config.load ──► scope.check(url) ── out of scope → exit 2, nothing sent
      │
      ▼
 fetch.collect(url) ─────────────────────────────── Observation
      ├─ GET url, redirects followed by hand:            redirect chain, final response
      │     each Location → scope.check → fetch or record "blocked"
      ├─ GET http://host/ (if url is https)               http_redirect (HTTP→HTTPS check)
      ├─ GET /<random-uuid>  (missing-page probe)         error page (verbose errors, soft-404 baseline)
      ├─ GET /.git/HEAD, GET /.env                        exposure probes
      └─ tlsprobe.inspect(host, 443)                      TLS version, cipher, chain, legacy versions
      │      (every request: delay, budget, timeout, 1 MiB body cap)
      ▼
 checks.run_all(observation) ── pure functions ──► list[Finding]
      ▼
 scoring.score(findings) ──► score 0-100, grade A-F
      ▼
 reporters.json / reporters.html ──► file or stdout; summary table on the terminal
```

## Modules

| Module | Responsibility | Network? |
|---|---|---|
| `cli.py` | Typer app: `scan` (`--format json|html`, `--fail-on`, `--ca-file`), `report` (JSON → HTML), `findings` (catalogue as Markdown), `--version` | no |
| `config.py` | Merge flags and defaults into a validated Pydantic `Config` | no |
| `scope.py` | Load `scope.yaml`; match hostnames (exact, or `*.example.com` subdomains), IPs and CIDRs; resolve hostnames and require every address to be allowed when the scope lists only IPs/CIDRs for it | DNS only |
| `fetch.py` | httpx client: manual redirects, per-hop scope check, request budget, delay, body cap; builds the `Observation` | yes |
| `tlsprobe.py` | `ssl` handshake (no verification) to record what is served, a second verified pass for trust and hostname, and single-version handshakes for TLS 1.0/1.1; parses the leaf with `cryptography` | yes |
| `checks/*.py` | One module per area; each exposes `check(obs) -> list[Finding]` | no |
| `scoring.py` | Score and grade | no |
| `remediation.py` | Per finding ID: nginx and Apache snippets | no |
| `reporters/` | JSON (Pydantic), HTML (Jinja2, autoescape, single file) | no |
| `models.py` | All data models | no |

## Data models (models.py, Pydantic v2)

- `Severity`: `critical | high | medium | low | info` (StrEnum).
- `Reference{standard, id, url}` e.g. `("ASVS 5.0", "3.4.1", …)`, `("OWASP Top 10 2025", "A02", …)`.
- `Finding{id, title, severity, category, url, evidence, remediation, references, snippets{nginx, apache}}`.
- `RedirectHop{url, status, location, in_scope, followed}`.
- `HTTPResponse{url, status, http_version, headers (multi-value, original order and case), elapsed_ms, body_bytes, truncated, body_excerpt}` plus the capped body, which checks can read but is excluded from JSON.
- `Fetch{requested_url, chain: [RedirectHop], response, error}`: one logical fetch. `response` is the last response received, which is the redirect itself when WebGuard declined to follow it.
- `TLSInfo{version, cipher, subject, issuer, sans, not_before, not_after, key, signature_algorithm, verified, verify_error, hostname_match, legacy_versions}`.
- `Observation{target, page: Fetch, requests_made}` in milestone 1; `http_twin`, `missing_page`, `probes` and `tls` are added by the milestones that collect them. It is everything the checks may look at.
- `ScanReport{tool, version, started_at, finished_at, target, scope, requests_made, observation_summary, findings, score, grade}`.

## Finding catalogue (v1.0)

IDs are stable: they appear in JSON, may be used in CI allow-lists, and are never reused. References are OWASP ASVS 5.0.0 requirement numbers (checked against the 5.0 English chapters) and OWASP Top 10 2025 categories. Where ASVS has no exact requirement, the closest one is cited and `docs/findings.md` says so.

| ID | Severity | Condition | ASVS 5.0 | Top 10 2025 |
|---|---|---|---|---|
| WG-HSTS-MISSING | high | HTTPS response without Strict-Transport-Security | 3.4.1 | A04 |
| WG-HSTS-SHORT | medium | `max-age` < 31536000; high when `max-age` is missing or invalid, because browsers then ignore the header | 3.4.1 | A04 |
| WG-HSTS-NO-SUBDOMAINS | low | no `includeSubDomains` | 3.4.1 (L2) | A04 |
| WG-CSP-MISSING | high | no Content-Security-Policy (report-only alone counts as missing, plus info note) | 3.4.3 | A02 |
| WG-CSP-NO-SCRIPT-SRC | medium | a policy exists but no policy has `script-src` or `default-src`, so scripts are unrestricted | 3.4.3 | A02 |
| WG-CSP-UNSAFE-INLINE | medium | `script-src`/`default-src` allows `'unsafe-inline'` without a nonce or hash | 3.4.3 | A02 |
| WG-CSP-UNSAFE-EVAL | medium | `'unsafe-eval'` in script sources | 3.4.3 | A02 |
| WG-CSP-WILDCARD | medium | `*`, `http:`, `https:` or `data:` as a script source | 3.4.3 | A02 |
| WG-CSP-NO-OBJECT-SRC | low | `object-src` not `'none'` (directly or via `default-src`) | 3.4.3 | A02 |
| WG-CSP-NO-BASE-URI | low | `base-uri` missing | 3.4.3 | A02 |
| WG-XCTO-MISSING | low | no `X-Content-Type-Options: nosniff` | 3.4.4 | A02 |
| WG-FRAMING | medium | neither CSP `frame-ancestors` nor a valid X-Frame-Options, or `frame-ancestors` allows any site; info if only X-Frame-Options (ASVS 3.4.6 calls it obsolete) | 3.4.6 | A02 |
| WG-REFERRER-POLICY | low | missing or `no-referrer-when-downgrade`; medium for `unsafe-url` | 3.4.5 | A02 |
| WG-PERMISSIONS-POLICY | info | no Permissions-Policy (no ASVS requirement; best practice) | — | A02 |
| WG-COOKIE-NO-SECURE | medium | cookie set over HTTPS without `Secure` | 3.3.1 | A04 |
| WG-COOKIE-NO-HTTPONLY | medium | session-like cookie (name matches sess, sid, auth, token, jwt, login, remember, identity; not csrf/xsrf) without `HttpOnly` | 3.3.4 | A02 |
| WG-COOKIE-NO-SAMESITE | low | no `SameSite`, or `SameSite=None` without `Secure` (medium) | 3.3.2 | A01 |
| WG-COOKIE-NO-PREFIX | info | session-like cookie without `__Host-`/`__Secure-` prefix | 3.3.3 | A02 |
| WG-NO-HTTPS-REDIRECT | high | `http://` version serves content instead of redirecting to HTTPS (a redirect to any `https://` URL counts, even an out-of-scope one) | 12.2.1 | A04 |
| WG-NO-HTTPS | critical | plain-HTTP target that does not redirect, and no TLS handshake on port 443 of the same host | 12.2.1 | A04 |
| WG-TLS-EXPIRED | critical | certificate past `notAfter` | 12.2.2 | A04 |
| WG-TLS-NOT-YET-VALID | high | before `notBefore` | 12.2.2 | A04 |
| WG-TLS-EXPIRING-SOON | low | expires in < 30 days | 12.2.2 | A04 |
| WG-TLS-HOSTNAME-MISMATCH | high | certificate does not cover the host | 12.2.2 | A04 |
| WG-TLS-UNTRUSTED | high | chain does not verify to a trusted root | 12.2.2 | A04 |
| WG-TLS-SELF-SIGNED | high | self-signed leaf (replaces UNTRUSTED for that cert) | 12.2.2 | A04 |
| WG-TLS-LEGACY-PROTOCOL | medium | TLS 1.0 or 1.1 accepted | 12.1.1 | A04 |
| WG-TLS-WEAK-KEY | medium | RSA < 2048 bits, EC < 256 bits | 12.1.2 | A04 |
| WG-TLS-WEAK-SIGNATURE | medium | SHA-1 or MD5 certificate signature | 12.1.2 | A04 |
| WG-SERVER-VERSION | low | `Server` header with a version number on any fetched response, including the error page (info without one) | 13.4.6 | A02 |
| WG-POWERED-BY | low | `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version` or `X-Generator` present | 13.4.6 | A02 |
| WG-DIRECTORY-LISTING | medium | autoindex page (Apache/nginx "Index of /", Python http.server, IIS, Tomcat) among fetched 200 responses | 13.4.3 | A02 |
| WG-GIT-EXPOSED | critical | `/.git/HEAD` returns `ref: refs/…` or a 40/64-hex object id | 13.4.1 | A02 |
| WG-ENV-EXPOSED | critical | `/.env` returns ≥ 2 `KEY=value` lines and is not HTML; values masked in evidence | 13.4.7, 13.3.1 | A02 |
| WG-VERBOSE-ERROR | medium | stack trace or debug page signatures (Python, Django, Werkzeug, Java, ASP.NET, PHP, Laravel, Rails, Node.js, SQL errors) in any fetched response | 16.5.1, 13.4.2 | A10 |

Severity reasoning: *critical* means an attacker gets something immediately (source, secrets, plaintext traffic); *high* removes a primary defence; *medium* weakens one; *low* is hardening; *info* is advice that never costs points.

## Key decisions

### How the header checks read policies

- Checks run on the last response received (the final page, or a redirect WebGuard declined to follow). HSTS is only checked on HTTPS responses, because browsers ignore it over HTTP.
- **CSP:** policies come from every `Content-Security-Policy` header (several headers and comma-separated policies are all enforced) and from `<meta http-equiv>` tags in the HTML `<head>`. Because the browser enforces all of them, a script weakness is reported only if *every* policy has it. CSP Level 3 rules are applied: a nonce or hash makes browsers ignore `'unsafe-inline'`, `'strict-dynamic'` with a nonce makes them ignore host and scheme sources, `script-src` falls back to `default-src`, `base-uri` does not. `Content-Security-Policy-Report-Only` blocks nothing, so it does not count as a policy.
- **Framing:** only `frame-ancestors` in a CSP *header* counts (browsers ignore it in `<meta>`); X-Frame-Options alone is an info finding because ASVS 5.0 calls it obsolete; `ALLOW-FROM` is unsupported and counts as missing.
- **Referrer-Policy:** like browsers, the last recognised token across all header values and `<meta name="referrer">` tags wins.
- Every finding comes from `checks/catalog.py`, which holds the title, default severity, remediation text and references for each ID, so a check cannot report a finding without them.

### Passive by construction

The request list is fixed in code (`fetch.collect`), not driven by response content, so WebGuard cannot be steered into crawling. The only content-driven requests are redirect hops, which are scope-checked and capped at 10. No request carries user-controlled payloads; the missing-page probe uses a random UUID path.

### Redirects are followed by hand

httpx's `follow_redirects` would fetch a cross-domain `Location` before WebGuard could object. WebGuard sets `follow_redirects=False`, resolves each `Location` against the current URL, and refuses the hop if it is not http(s), revisits a URL (loop), exceeds 10 redirects, would exceed the request budget, or leaves the scope. Only then is the next request sent. Blocked hops stay in the report as `followed: false` with a `blocked_reason`, because "this site redirects you to X" is itself useful evidence.

One httpx detail: even with `follow_redirects=False` it pre-builds the next request for any 3xx with a `Location`, and raises on values such as `javascript:alert(1)` before the response can be read. A thin transport wrapper renames `Location` on the way in so httpx ignores it, and `fetch.py` restores the name when recording headers.

### Request hygiene

- `trust_env=False`: no proxy variables and, more importantly, no `.netrc` credentials are picked up from the environment and sent to the target.
- URLs with a user name or password are refused, so credentials never reach a request or a report.
- One fixed User-Agent, `Accept: */*`, GET only, bodies streamed and cut at 1 MiB.
- The only traffic before scope is confirmed is a DNS lookup, and only for hostnames the scope file does not list by name.

### Avoiding soft-404 false positives

Many sites answer every path with `200` and an HTML shell (OWASP Juice Shop does exactly this). Exposure checks therefore validate content, not status: the 200 must come from the probed path itself (not a redirect target); `/.git/HEAD` must be a git ref or object id; `/.env` must hold at least two `KEY=value` lines and not look like HTML; and a body identical (SHA-256) to the random missing page's is never a finding. Disclosure checks only read responses WebGuard already has (page, missing page, probes): nothing extra is requested to hunt for listings or errors.

### Secrets never reach a report

Cookie values are replaced by `***` everywhere a report could show them: in cookie finding evidence and in the recorded `Set-Cookie` response headers (masked when the report is serialized; checks still see the real header in memory). If `/.env` is exposed, evidence lists key names only (`DB_PASSWORD=****`), and the `/.env` probe's stored body excerpt is redacted the same way before it can reach a report. Body excerpts are capped at 256 characters, control characters stripped, and HTML-escaped by Jinja2 autoescape in the HTML report. The HTML report carries `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'` as a meta tag and contains no JavaScript, since it embeds text chosen by the scanned site.

### TLS inspected separately from HTTP

httpx verifies certificates and refuses bad ones, which would hide exactly what we want to report. All HTTP requests therefore use `verify=False` (nothing secret is ever sent), and trust is judged only by `tlsprobe`, which connects with verification off to record what is served, then verifies separately (chain against the system store, then hostname), mirroring NetRecon's approach. A site with a broken certificate still gets its headers checked, and the certificate problem is reported as its own finding.

The probe makes four handshakes, paced like HTTP requests: (1) inspect, with verification off and every protocol and cipher allowed (`ALL:@SECLEVEL=0`), recording version, cipher and the leaf certificate; (2) verify the chain against the system trust store, with the hostname checked separately against the SANs (RFC 6125: exact names, one left-most wildcard label, IP SANs for IP targets, Common Name ignored as browsers do); (3) and (4) one handshake pinned to TLS 1.0 and one to TLS 1.1. A legacy result is `accepted`, `refused`, or `not tested` when the local OpenSSL cannot offer that version or the network gave no answer, so WebGuard never guesses.

Python's `ssl` cannot verify at a chosen time, so an expired certificate also fails verification. The TLS checks report that as WG-TLS-EXPIRED only, not also as untrusted; a self-signed certificate is reported as WG-TLS-SELF-SIGNED instead of WG-TLS-UNTRUSTED.

Which endpoint is probed: the HTTPS page the fetch ended on; else the HTTPS target; else, for a plain-HTTP site, port 443 of the same host (that is how WG-NO-HTTPS is decided). For an `https://` target on port 443 the `http://` twin is fetched too, to check that plain HTTP redirects; on other ports the matching HTTP port is unknown, so the report says "not tested".

### Reports

The JSON report is the Pydantic model serialized as is; its schema carries `schema_version` ("1.0"), is described in `docs/report-schema.md`, exported as `docs/report.schema.json`, and pinned by a golden test built from a fixed, hand-made observation. The HTML report is rendered from that same serialized data (`model_dump(mode="json")`), not from the in-memory objects, so every masking rule that applies to JSON applies to HTML too, and `webguard report saved.json` gives exactly the page `scan --format html` would have. The template is one file with inline CSS, autoescape on, no JavaScript and a CSP meta tag; site-supplied text is never turned into links.

### Private CAs

`--ca-file` adds PEM certificates to the system trust store for the verification handshake only (the inspect and legacy handshakes do not verify). It exists for internal sites and for the lab, whose hardened nginx has a certificate from a lab CA; without it the lab could not show a grade A.

### Docker lab

`lab/docker-compose.yml` runs three targets on an internal network (172.29.0.0/24, `internal: true`, nothing published): OWASP Juice Shop, a weak nginx (`nginx-weak.conf`, every misconfiguration WebGuard checks for: no headers, bare cookie, autoindex, served `.git/HEAD` and `.env` with fake values, a fake debug 404 page, `X-Powered-By`, versioned `Server`, a self-signed 1024-bit certificate for the wrong name, TLS 1.0/1.1) and a hardened nginx (`nginx-good.conf`, the remediation snippets applied). A one-shot `certs` service makes the lab CA and both certificates. The scanner runs as the WebGuard image on the same network, which also works on Docker Desktop, where container IPs are not reachable from the host. `pytest -m lab` drives those scanner runs and asserts the hardened site gets an A with only the info finding, the weak one triggers every expected ID, and Juice Shop's catch-all pages are not reported as exposed files.

### Scoring

Start at 100, subtract per finding: critical 40, high 15, medium 8, low 3, info 0. Each check area (headers, cookies, TLS, transport, disclosure, exposure) loses at most 40 points so one noisy area cannot zero the score alone. Grade: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F < 60; any critical finding caps the grade at F regardless of score. Weights live in one table in `scoring.py` and are tested. The JSON report carries `score`, `grade`, the points lost per category after the cap, and `capped_by_critical` (true when a critical finding forced an F the score alone would not have given).

### Remediation snippets

`remediation.py` holds an nginx and an Apache httpd snippet for every finding ID (a test fails if one is missing), and each finding in the report carries them as `fixes`. They are starting points to adapt: CSP sources, certificate paths and cookie names depend on the site. Where the fix is not web-server configuration (renewing a certificate, turning off a framework's debug mode), the snippet says what to do in a comment. `docs/findings.md` is generated from the catalogue and the snippets with `webguard findings -o docs/findings.md`, and a test fails when it is out of date.

## Dependencies

| Package | Why |
|---|---|
| httpx | HTTP client with explicit redirect control, timeouts, and good test mocking (respx) |
| typer | CLI from type hints, consistent with modern Python tooling |
| pydantic v2 | Typed models, validation of config and scope, stable JSON output |
| beautifulsoup4 | Read `<meta http-equiv>` CSP/referrer tags and detect autoindex pages |
| cryptography | Parse certificates (keys, signature algorithms, SANs) |
| jinja2 | HTML report with autoescape |
| pyyaml | Scope file (`safe_load` only) |

Dev: pytest, respx, pytest-cov, ruff, mypy. All pinned in `uv.lock`.

## Error handling and exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished (findings do not change the exit code by default) |
| 1 | Scan finished and `--fail-on <severity>` threshold was met (for CI gating) |
| 2 | Usage or scope error: bad flags, missing scope file, target out of scope; nothing was sent |
| 3 | Target unreachable (DNS failure, connection refused, timeout on the first request) |

Individual probe failures (e.g. `/.env` times out) are recorded on the observation and never abort the scan.

## Testing strategy

- **Unit tests** for every check from header/body fixtures; table-driven with `pytest.mark.parametrize`.
- **respx** mocks for `fetch.py`: redirect chains, blocked hops, budget exhaustion, body cap, timeouts.
- **In-test certificates** generated with `cryptography`, served by a local `ssl` server on 127.0.0.1 for `tlsprobe`.
- **Golden JSON** schema test for the report.
- **Lab integration tests** (`pytest -m lab`) against the Docker lab, opt-in, not in default CI.
- Tests never touch the internet: a conftest fixture fails any test that opens a socket to a non-loopback address.

## Limitations (also in the README)

- One URL per run; WebGuard does not crawl, so headers on other pages are not seen.
- Results reflect what the server sent to WebGuard's User-Agent from WebGuard's network location; CDNs and WAFs may answer differently.
- Legacy TLS detection depends on the local OpenSSL build; where it cannot offer TLS 1.0/1.1, the result is "not tested".
- A passing grade means the browser-facing configuration is sound, not that the application is free of vulnerabilities.
