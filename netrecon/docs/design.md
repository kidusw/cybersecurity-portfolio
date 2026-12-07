# NetRecon — Design

This document describes how NetRecon v1.0 is built and why. The schedule and checklist live in [PLAN.md](PLAN.md).

## Goals

1. Find open TCP ports on authorized targets quickly, without admin rights, on Windows and Linux.
2. Say what is listening (service, product, version) and how its TLS is configured.
3. Produce reports a person can read (HTML) and a machine can process (JSON).
4. Make unauthorized or aggressive scanning hard to do by accident.

Non-goals for v1.0: SYN or raw-packet scanning, UDP, OS fingerprinting, vulnerability checks, exploitation.

## Pipeline

```
flags + scope.yaml
      │
      ▼
 config.Load ──► scope.Check ──► target list (hosts, expanded CIDRs) × port list
                     │
                     └── any target outside scope → exit with error, nothing sent
      ▼
 orchestrator.Run
      ├─ jobs chan (target, port)
      ├─ N workers ── rate.Limiter.Wait(ctx) ── scanner.Probe
      │                                           └─ if open: service.Identify, tlsinspect.Inspect
      └─ results chan ──► collector (sorted PortResults, findings)
      ▼
 dns.Lookup (per hostname, once)
      ▼
 reporter.JSON / reporter.HTML ──► file or stdout
```

## Packages

| Package | Responsibility | Depends on |
|---|---|---|
| `cmd/netrecon` | Cobra commands, flag wiring, signal handling, exit codes | `config`, `orchestrator`, `reporter` |
| `internal/config` | Defaults, port-list parsing (`22,80`, `1-1024`, `top100`) and validation with upper limits (timeout ≤ 30 s, concurrency ≤ 1000, rate ≤ 1000/s) | stdlib |
| `internal/scope` | Parse `scope.yaml` (strict keys; IPv4 /8 and IPv6 /32 are the broadest entries allowed); expand target CIDRs (at most 65,536 addresses per run); resolve hostnames; decide in/out of scope | `gopkg.in/yaml.v3`, `pkg/models` |
| `internal/orchestrator` | Job generation, worker pool, rate limiting, cancellation, progress | `scanner`, `service`, `tlsinspect`, `dns` |
| `internal/scanner` | One TCP connect probe; classify open / closed / filtered | `pkg/models` |
| `internal/service` | Banner grab and signature matching | `pkg/models` |
| `internal/dns` | A, AAAA, MX, TXT, NS and PTR lookups through `net.Resolver` | `pkg/models` |
| `internal/tlsinspect` | Handshake, certificate fields, chain and hostname verification, findings | `pkg/models` |
| `internal/reporter` | JSON encoding and single-file HTML with `html/template` | `pkg/models` |
| `pkg/models` | Shared data types; the JSON report schema | stdlib |

`internal/` packages cannot be imported from outside the module, which keeps the public surface to `pkg/models` (the report schema) only.

## Key decisions

### TCP connect scanning only
A full connect through `net.Dialer.DialContext` needs no admin rights, no Npcap and no raw sockets, and behaves the same on Windows and Linux. The cost is that every open port completes a handshake and may be logged by the target. That is acceptable, and arguably desirable, for authorized testing.

### Port state classification

| Dial result | State | Reason |
|---|---|---|
| Connection established | `open` | `syn-ack` |
| Connection refused (RST): `ECONNREFUSED`, or `WSAECONNREFUSED` (10061) on Windows | `closed` | `conn-refused` |
| No answer before `--timeout` | `filtered` | `no-response` |
| ICMP host or network unreachable | `filtered` | `host-unreachable`, `net-unreachable` |
| This machine's firewall or policy refused the connect: `EACCES`/`EPERM`, or `WSAEACCES` (10013) on Windows | `filtered` | `blocked-locally` |
| Anything else | `filtered` | `error` |

The Winsock codes are matched explicitly because Go's `syscall.ECONNREFUSED` and friends are placeholder values on Windows that never match what `connectex` returns (`internal/scanner/errno_windows.go`).

A host is "reachable" if any port answered with `open` or `closed`. On Windows, a local firewall that silently drops packets makes closed ports look `filtered`; this is documented as a limitation rather than worked around. Example seen during development: on a Windows 11 PC, connecting to `127.0.0.1:137` (NetBIOS) fails with `WSAEACCES` rather than a RST, so it reports `filtered (blocked-locally)`.

By default the report lists only open ports; every host still gets open/closed/filtered counts. `--all` lists closed and filtered ports too. `latency_ns` is the time to complete (or fail) the handshake; on Windows the clock can round sub-millisecond loopback connects down to 0.

### Scope enforcement happens before any network I/O
`scope.Check` runs after flag parsing and before the orchestrator starts. Hostnames are resolved once, and the resolved IPs (not just the names) must fall inside the allowed CIDRs or match an allowed host. This stops a hostname that points outside the scope from sneaking in. There is no flag to bypass the scope file.

### Concurrency model
- A producer goroutine feeds (target, port) jobs into an unbuffered jobs channel; a fixed pool of `--concurrency` workers (default 100) reads from it, so at most that many connections are ever in flight.
- A shared `golang.org/x/time/rate` limiter (default 50/s, burst 1) is awaited before each dial, so the rate holds however many workers there are.
- Every blocking call takes the run's `context.Context`. Ctrl-C (`signal.NotifyContext`) cancels it: workers stop taking jobs, in-flight dials return, and partial results are still written with the report marked as interrupted.
- Results go through one results channel to a single collector goroutine, so no result slice is shared between goroutines.
- The collector counts every result per host but stores only the ones the caller keeps (open ports, or everything with `--all`), so memory stays flat on large scans where most ports are closed. Kept results are sorted by target order and port, because workers finish in any order.
- Progress (`done/total, open, elapsed`) is redrawn on one line at most four times a second, and only when stderr is an interactive terminal, so piped output and CI logs stay clean.

### Service identification
For an open port: set a short read deadline (default 1 s) and read up to 1 KiB of banner. If nothing arrives and the port is a known HTTP port (80, 8080, 8000, 8443…), send `HEAD / HTTP/1.0\r\n\r\n` and read the response. Match against an ordered signature table (regexes for SSH, FTP, SMTP, HTTP `Server:` headers, Redis `-NOAUTH`/`+PONG`, the MySQL handshake). Unknown banners are kept with `Confidence: "low"` and the IANA port name as a guess. Banners are truncated and stripped of control characters before they reach a report.

### TLS inspection
Handshake with `InsecureSkipVerify: true` so that broken certificates can still be inspected, then verify the chain and hostname separately with `x509.Certificate.Verify` and `VerifyHostname`. Verification failures become findings, not errors. Findings in v1.0: expired or not-yet-valid certificate, self-signed certificate, untrusted chain, hostname mismatch, TLS 1.0 or 1.1 negotiated.

### Reports
- JSON is the source of truth. It is produced by `encoding/json` from `models.ScanReport` and carries `"schema_version"` so consumers can detect changes.
- HTML is a single self-contained file (inline CSS, no external assets, no JavaScript needed) rendered with `html/template`, which escapes banners and certificate fields. That matters because those strings come from the scanned host and are untrusted.

## Dependencies

| Module | Why |
|---|---|
| `github.com/spf13/cobra` | CLI commands and flags (milestone 1) |
| `golang.org/x/time/rate` | Token-bucket rate limiter (milestone 3) |
| `gopkg.in/yaml.v3` | Scope and config file parsing (milestone 1) |

Everything else (networking, DNS, TLS, templates, tests) uses the standard library.

## Error handling and exit codes

| Code | Meaning |
|---|---|
| 0 | Scan completed |
| 1 | Runtime error (cannot write report, etc.) |
| 2 | Invalid flags, config or scope file |
| 3 | Target outside scope |
| 130 | Interrupted by Ctrl-C (partial report written) |

Per-port network errors are not failures; they decide the port state.

## Testing strategy

- **Unit tests** (table-driven): port list parsing, CIDR expansion, scope decisions, error-to-state classification, banner signatures against fixtures in `testdata/`, finding rules.
- **Integration tests** without external network: `net.Listen` on `127.0.0.1:0` for an open port; a port opened and then closed for `closed`; `httptest` and in-test TLS servers using certificates generated with `crypto/x509` (expired, self-signed, wrong host).
- **Race detector**: CI runs `go test -race ./...` on Ubuntu and Windows.
- **Lab tests** (manual, milestone 4 onward): the Docker Compose lab on an internal network.

## Limitations (to be documented in the README)

- Connect scans complete handshakes and are visible in target logs.
- Firewalls that drop packets make closed ports look `filtered`; heavy rate limits on the target can do the same.
- Service identification is banner-based and can be fooled by a service that lies about itself.
- IPv6 CIDR expansion is capped to keep target lists reasonable.
