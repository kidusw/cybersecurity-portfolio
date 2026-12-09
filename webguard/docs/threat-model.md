# WebGuard threat model

WebGuard sends requests to web servers and then puts what they answered into reports that people open in a browser. So it has two kinds of risk: harm it could do to the sites it scans, and harm a hostile site could do to WebGuard, its operator, or whoever reads the report. This document lists both and what the code does about each.

## Assets and trust boundaries

```
 operator ── URL, flags, scope.yaml ──► WebGuard ── HTTP(S) GETs, TLS handshakes ──► web server (untrusted)
                                           │  ▲
                                           │  └── headers, bodies, redirects, certificates (untrusted)
                                           ▼
                              JSON / HTML report ──► people, browsers, CI
```

- **Trusted:** the operator, the scope file they wrote, the `--ca-file` they chose, the installed package.
- **Untrusted:** everything a server sends: status lines, headers, cookies, redirect targets, bodies, certificates, timing.
- **Assets:** the scanned site's availability and data; the operator's machine and network position; the integrity of reports and the safety of anyone who opens them.

## Misuse and harm to targets

| Threat | Mitigation |
|---|---|
| Scanning a site the operator is not authorized to test (typo, a hostname that resolves somewhere unexpected) | Every scan needs a scope file and there is no bypass flag. The target host is checked **before any request**: a name that is not listed is allowed only if every address it resolves to is in scope. Broad entries are rejected (IPv4 wider than /8, IPv6 wider than /32). Exit code 2, "nothing was sent". |
| A redirect leading the scanner to a third party | Redirects are followed by hand. Every hop is scope-checked before it is requested; an out-of-scope hop is recorded in the report and not followed. Only `http` and `https` are followed, at most 10 hops. |
| Load on the target | A fixed request list (no crawling, nothing driven by page content): the page and its redirects, the `http://` twin, one random missing page, `/.git/HEAD`, `/.env`, and four TLS handshakes. A budget of 20 requests per scan, a 0.5 s minimum delay between requests and handshakes, a 10 s timeout. |
| Changing state on the target | GET only, no request bodies, no credentials, no attack payloads. Nothing is submitted, logged into or written. |
| Reading secrets that are exposed | Exposed `.env` values are replaced by `****` before they are stored, and cookie values by `***` before anything is serialized, so a report can be shared without spreading the secrets it found. |

## Attacks from targets on WebGuard and its users

| Threat | Mitigation |
|---|---|
| Huge or endless responses (memory exhaustion, slowloris) | Bodies are read up to 1 MiB and then the stream is closed (`truncated: true`). Every request has connect, read, write and pool timeouts. |
| Malformed redirects (`javascript:` URLs, invalid hosts) crashing the client | `Location` is hidden from httpx's own redirect logic and parsed by WebGuard; anything it cannot parse or that is not http(s) becomes a blocked hop with a reason. |
| Cross-site scripting through the HTML report (a header, body excerpt or evidence containing markup) | Jinja2 autoescape is on for the whole template. The report contains no JavaScript and carries `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:`, so even a missed escape cannot run script or load anything. Site-supplied strings are never made into links; only reference URLs from WebGuard's own catalogue are. A test renders hostile header values and asserts no `<script` survives. |
| Control characters or terminal escape sequences in excerpts | Excerpts are stripped of control characters and capped at 256 characters. Terminal output shows status codes and IDs, not bodies. |
| Soft-404 pages producing false alarms that waste the operator's time | Exposure findings need matching content from the probed path itself (not a redirect target) that differs from the random missing page. Juice Shop, which answers every path with its app page, is part of the lab tests for exactly this. |
| A hostile certificate or TLS server crashing the probe | Certificate fields are parsed with `cryptography`; any parse or handshake error is recorded as `error` / `verify_error` and the scan continues. Legacy protocol tests report `not tested` rather than guessing. |

## The operator's own system

| Threat | Mitigation |
|---|---|
| Leaking the operator's proxy settings or credentials to the target | httpx runs with `trust_env=False`: no proxy variables, no `.netrc`. URLs with user info (`https://user:pass@host`) are refused. |
| Running with more privilege than needed | The container image runs as uid 10001 with no added capabilities. Installing the dependencies checks the hashes in `uv.lock`. |
| Accidentally committing scan output or scope files | `scope.yaml`, `reports/` and top-level `*.json` are git-ignored. |
| Supply chain | Dependencies are locked with hashes in `uv.lock`; CI installs with `--locked`. GitHub Actions are pinned to major versions, and setup-uv to a commit. |

## Out of scope

- Authenticated scanning, crawling, and active vulnerability testing (injection, fuzzing). WebGuard is deliberately passive.
- Detecting what a CDN or WAF shows to other clients or regions.
- Defending against an operator who edits the scope file to cover sites they are not allowed to scan. The scope file records intent; it is not access control.
