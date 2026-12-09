# WebGuard JSON report schema (version 1.0)

`webguard scan` writes one JSON document per scan. The machine-readable JSON Schema is [report.schema.json](report.schema.json), generated from the Pydantic models. A test fails if it falls out of date, and a golden test ([tests/golden/report.json](../tests/golden/report.json)) pins the exact output for a fixed scan.

## Stability rules

- `schema_version` is `"1.0"`. It changes only when a field is removed, renamed or changes meaning. New optional fields can appear without a version change, so readers should ignore fields they do not know.
- Finding IDs (`WG-...`) are stable and never reused. The full list is in [findings.md](findings.md).
- Secrets never appear: cookie values are written as `name=***`, and an exposed `.env` file's values as `KEY=****`. Response bodies are not stored, only a short excerpt (at most 256 characters, control characters removed).
- Timestamps are ISO 8601 in UTC.

## Top level

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | string | `"1.0"` |
| `tool` | string | `"webguard"` |
| `version` | string | WebGuard version that wrote the report |
| `started_at`, `finished_at` | timestamp | When the scan ran |
| `target` | string | The normalized URL that was scanned |
| `scope` | object | `name` and `allow` list from the scope file |
| `observation` | Observation | Everything WebGuard requested and saw |
| `findings` | list of Finding | Most severe first, then by ID |
| `score` | Score | Score and grade |

## Score

| Field | Type | Meaning |
|---|---|---|
| `score` | integer | 0 to 100 |
| `grade` | string | `A`, `B`, `C`, `D` or `F` |
| `deductions` | object | Points lost per category, after the cap of 40 per category |
| `capped_by_critical` | boolean | True when a critical finding forced an F that the score alone would not have given |

## Finding

| Field | Type | Meaning |
|---|---|---|
| `id` | string | Stable ID, e.g. `WG-HSTS-MISSING` |
| `title` | string | One-line description |
| `severity` | string | `critical`, `high`, `medium`, `low` or `info` |
| `category` | string | `headers`, `cookies`, `transport`, `tls`, `disclosure` or `exposure` |
| `url` | string | Where it was seen |
| `evidence` | string | What WebGuard saw (at most 512 characters) |
| `remediation` | string | How to fix it |
| `references` | list | `standard`, `id` and optional `url`: OWASP ASVS 5.0 requirements and OWASP Top 10 2025 categories |
| `fixes` | object | Configuration snippets keyed by server: `nginx`, `apache` |

## Observation

| Field | Type | Meaning |
|---|---|---|
| `target` | string | The scanned URL |
| `page` | Fetch | The target page, with its redirect chain |
| `http_twin` | Fetch or null | For an `https://` target on port 443: the `http://` URL, to see whether it redirects to HTTPS |
| `http_twin_note` | string or null | Why the twin was not requested |
| `tls` | TLSInfo or null | The TLS probe of the HTTPS endpoint |
| `missing_page` | Fetch or null | A random path that should not exist (`/webguard-<32 hex>`) |
| `probes` | object | `/.git/HEAD` and `/.env`, keyed by path |
| `requests_made` | integer | HTTP requests sent, redirects included |
| `tls_handshakes` | integer | TLS handshakes made by the probe |

## Fetch

| Field | Type | Meaning |
|---|---|---|
| `requested_url` | string | The URL asked for |
| `chain` | list of RedirectHop | Redirects, in order |
| `response` | HTTPResponse or null | The last response received |
| `error` | string or null | Why the fetch failed (`ExceptionName: message`) |

## RedirectHop

| Field | Type | Meaning |
|---|---|---|
| `url` | string | URL that answered with a redirect |
| `status` | integer | 301, 302, 303, 307 or 308 |
| `location` | string or null | Where it pointed |
| `followed` | boolean | False when the hop was not followed |
| `blocked_reason` | string or null | e.g. out of scope, unsupported scheme, too many redirects |

## HTTPResponse

| Field | Type | Meaning |
|---|---|---|
| `url` | string | URL of the response |
| `status` | integer | HTTP status |
| `http_version` | string | e.g. `HTTP/1.1` |
| `headers` | list of [name, value] | Every header in the order received; `Set-Cookie` values masked |
| `elapsed_ms` | integer | Time to the response headers |
| `body_bytes` | integer | Bytes read (at most 1 MiB) |
| `truncated` | boolean | True when the body was longer than the cap |
| `body_excerpt` | string | Start of the body, at most 256 characters |

## TLSInfo

| Field | Type | Meaning |
|---|---|---|
| `host`, `port` | string, integer | Endpoint probed |
| `error` | string or null | Set when no handshake succeeded; other fields are then empty |
| `version`, `cipher` | string | Negotiated protocol and cipher |
| `subject`, `issuer`, `serial_number` | string | Leaf certificate |
| `sans` | list of string | Subject Alternative Names, as `DNS:name` or `IP:address` |
| `not_before`, `not_after` | timestamp | Validity period |
| `key_type`, `key_bits`, `signature_algorithm` | string, integer, string | Key and signature |
| `self_signed` | boolean | Subject equals issuer and the signature verifies with its own key |
| `verified` | boolean | Chain verified against the system trust store (plus `--ca-file`) |
| `verify_error` | string or null | Why verification failed |
| `hostname_match` | boolean or null | RFC 6125 match of the target host against the SANs |
| `legacy_protocols` | object | `TLSv1` and `TLSv1.1`: `accepted`, `refused` or `not tested` |
