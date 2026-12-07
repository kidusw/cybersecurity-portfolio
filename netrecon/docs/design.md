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
      │                 └─ if open: rate.Limiter.Wait(ctx) ── service.Identify
      │                             if TLS candidate: rate.Limiter.Wait(ctx) ── tlsinspect.Inspect (+ service.IdentifyTLS)
      └─ results chan ──► collector (sorted PortResults, findings)
      ▼
 dns.Lookup (per hostname target, once; skipped for IPs, CIDRs and localhost)
      ▼
 reporter.JSON / reporter.HTML ──► file or stdout
```

## Packages

| Package | Responsibility | Depends on |
|---|---|---|
| `cmd/netrecon` | Cobra commands, flag wiring, signal handling, exit codes, terminal summary, DNS lookups after the scan | `config`, `scope`, `orchestrator`, `scanner`, `service`, `tlsinspect`, `dns`, `reporter` |
| `internal/config` | Defaults, port-list parsing (`22,80`, `1-1024`, `top100`) and validation with upper limits (timeout ≤ 30 s, concurrency ≤ 1000, rate ≤ 1000/s) | stdlib |
| `internal/scope` | Parse `scope.yaml` (strict keys; IPv4 /8 and IPv6 /32 are the broadest entries allowed); expand target CIDRs (at most 65,536 addresses per run); resolve hostnames; decide in/out of scope | `gopkg.in/yaml.v3`, `pkg/models` |
| `internal/orchestrator` | Job generation, worker pool, rate limiting, cancellation, progress; calls an `Identifier` and a `TLSInspector` (interfaces) on open ports; collects findings | `scanner`, `pkg/models` |
| `internal/scanner` | One TCP connect probe; classify open / closed / filtered | `pkg/models` |
| `internal/service` | Banner grab, the two safe probes, signature matching, banner sanitizing | `pkg/models` |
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
The connect probe closes its connection at once, so identification opens one more connection to each open port. That dial waits for the shared rate limiter like any other and runs on the same worker, so `--rate` and `--concurrency` bound it too; `--no-service` turns it off.

1. **Probe, only where the protocol needs one.** Services that speak first (SSH, FTP, SMTP, MySQL) get nothing. On common plain-HTTP ports (80, 81, 591, 3000, 5000, 8000, 8008, 8080, 8081, 8888, 9000) NetRecon sends `HEAD / HTTP/1.0\r\n\r\n`; on 6379 it sends `PING\r\n`. Neither changes state on the server. These two strings are the only bytes NetRecon ever writes to a target, and the integration tests check that a silent service receives nothing. The probe is sent straight away rather than after waiting for a banner, because HTTP and Redis servers never speak first and waiting would cost a full read timeout per port. TLS ports (443, 8443) get no plain-text probe; TLS inspection handles them and then identifies the service inside TLS (see below).
2. **Read.** Wait up to 1 s (never more than `--timeout`) for the first bytes, then keep reading for 150 ms more to collect multi-packet greetings, up to 1 KiB in all. Cancellation closes the connection immediately.
3. **Match** against an ordered signature table (`internal/service/signatures.go`); the first match wins:

| Signature | Recognizes | Product / version from |
|---|---|---|
| MySQL | First packet: 3-byte length, sequence 0, then a v10 handshake (`0x0a` + NUL-terminated version) or an error packet (`0xff`, e.g. "Host … is not allowed to connect") | Version string; `5.5.5-10.11.6-MariaDB…` → MariaDB 10.11.6 |
| SSH | `SSH-<proto>-<software>` at the start (RFC 4253) | `OpenSSH_9.6p1` → OpenSSH 9.6p1 |
| HTTP | `HTTP/x.y NNN` status line | `Server:` header, `nginx/1.27.3` → nginx 1.27.3 |
| Redis | `+PONG`, `-NOAUTH`, `-DENIED Redis` | Product only (finding the version would need `INFO`, which NetRecon does not send) |
| SMTP | `220 … ESMTP`/`SMTP` | Postfix, Exim, Sendmail, OpenSMTPD, Microsoft ESMTP |
| FTP | `220` greeting naming FTP or a known server | vsftpd, ProFTPD, Pure-FTPd, FileZilla Server, Microsoft FTP |
| bare `220` | A `220` greeting naming neither | Port decides: 21 → ftp, 25/465/587/2525 → smtp |
| TLS alert | A TLS alert record (`0x15 0x03 0x0n`), typically a TLS server's reply to the HTTP probe | Name `tls`; marks the port for TLS inspection |

Confidence is `high` when a protocol signature matched (and for FTP/SMTP, a known product), `medium` when only the protocol or a port hint matched, and `low` when nothing matched and the name is a guess from the port number (`unknown` for ports without a usual service). Unmatched banners are kept.

Banners and every extracted field come from the target and are untrusted. `service.Sanitize` turns every byte outside printable ASCII (escape sequences, control characters, non-ASCII) into a space, collapses runs of spaces and cuts the result to 256 bytes; product and version fields are cut to 64. A fuzz test (`FuzzMatch`) checks that no input gets a raw byte into a report field.

### DNS lookups
After the scan, every distinct hostname target gets A, AAAA, MX, NS and TXT queries (in parallel) and PTR queries for up to 8 of the addresses found, each bounded by `--timeout`, through `net.Resolver` (the system's resolver; the scanned hosts are never queried directly). IP and CIDR targets are skipped, as is `localhost` (RFC 6761 keeps it out of DNS). "No such name" or "no records" is an answer, not an error; other failures (timeouts, SERVFAIL) are printed as warnings and the answers that did arrive are kept. Record values are stripped of control characters and capped at 512 bytes, since the zone owner controls them. `--no-dns` turns lookups off. Results go into `ScanReport.DNS`, keyed by hostname; a PTR record carries the address it was looked up for in `name`.

The resolver is an interface (`dns.Resolver`, the subset of `*net.Resolver` used), and `main` passes `net.DefaultResolver` for both the scope check and these lookups, so tests use fakes and never touch real DNS.

### TLS inspection
**Which ports.** TLS is tried on an open port when it is a well-known implicit-TLS port (443, 465, 636, 853, 989–995, 2376, 3269, 4443, 5061, 5986, 6443, 8443, 9443, 10443), when service detection saw a TLS alert, or when the port stayed silent during service detection (many TLS services wait for the client). Ports with a recognized plain-text service are skipped, and with `--no-service` only the well-known ports are tried. The handshake is one more connection, so it waits for the rate limiter like every other dial. `--no-tls` turns inspection off. STARTTLS (SMTP 25/587, IMAP 143, FTP `AUTH TLS`) is not attempted.

**Handshake.** `tls.Client` with `InsecureSkipVerify: true`, so broken certificates can still be inspected, with `MinVersion` lowered to TLS 1.0 and every cipher suite Go implements (including the ones `tls.InsecureCipherSuites` lists), so legacy servers are reported rather than failing the handshake. For a hostname target the name is sent as SNI. The handshake is bounded by `--timeout` and the run's context.

**Recorded** (`models.TLSInfo`): negotiated version and cipher suite, SNI sent, leaf subject, issuer, SANs (DNS names and IPs), serial number, signature algorithm, public key (`RSA 2048`, `ECDSA P-256`, `Ed25519`), validity dates, and the results below. Certificate text is chosen by whoever made the certificate, so control characters are stripped and fields are capped at 256 bytes.

**Verification**, separate from the handshake:
- *Chain:* `x509.Certificate.Verify` with the system roots and the intermediates the server sent, at a moment inside the leaf's validity period. That way an expired certificate with a good chain is reported as expired, not as untrusted, and an untrusted chain is still caught when the certificate has also expired. `verified` and `verify_error` record the result.
- *Self-signed:* issuer equals subject and the certificate's own key verifies its signature (`CheckSignature`, since `CheckSignatureFrom` also demands the CA flag, which many self-signed server certificates lack).
- *Hostname:* `VerifyHostname` against the target's name, only when the target was given as a hostname. Scanning by IP does not check names, because it would flag almost every certificate.

**Findings** (`ScanReport.findings`, sorted by target, port and ID):

| ID | Severity | When |
|---|---|---|
| `TLS-EXPIRED` | high | now is after NotAfter |
| `TLS-NOT-YET-VALID` | medium | now is before NotBefore |
| `TLS-EXPIRING-SOON` | low | fewer than 30 days left |
| `TLS-SELF-SIGNED` | medium | self-signed (replaces the untrusted-chain finding) |
| `TLS-UNTRUSTED-CHAIN` | medium | chain does not reach a trusted root |
| `TLS-HOSTNAME-MISMATCH` | medium | hostname target not covered by the certificate |
| `TLS-WEAK-VERSION` | medium | TLS 1.0 or 1.1 negotiated (RFC 8996) |
| `TLS-WEAK-KEY` | medium | RSA key under 2048 bits |

Findings are observations, not failures: they never change the exit code.

**Service inside TLS.** After the handshake, `service.IdentifyTLS` runs on the TLS connection: HEAD on HTTPS ports (443, 4443, 8443, 9443, 10443), otherwise it just reads (IMAPS, POP3S and SMTPS greet first). If that result is more confident than the plain-text one it replaces it, with `http` renamed `https`. A TLS port where nothing more is known is named `tls`.

### Reports
- JSON is the source of truth. It is produced by `encoding/json` from `models.ScanReport` and carries `"schema_version"` so consumers can detect changes. The schema and its stability rules are in [report-schema.md](report-schema.md). A golden-file test (`internal/reporter`, `testdata/report_golden.json`) fails on any change to the encoded form, so the schema cannot drift by accident; `go test ./internal/reporter -update` rewrites it after a deliberate change.
- HTML is a single self-contained file (inline CSS, no external assets, no JavaScript) rendered with `html/template` from an embedded template (`internal/reporter/report.html.tmpl`). The template escapes banners, certificate fields and DNS values by context, which matters because those strings come from the scanned host. As a second line of defense the page sets `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, so nothing can execute or load even if an escape were missed. Tests push `<script>` and `<img onerror>` payloads through every untrusted field. Findings are listed most severe first; it adapts to light and dark mode.
- `netrecon report --input scan.json [-o scan.html] [--format html|json]` renders a saved JSON report, so a scan never has to be repeated to get another format. It refuses files that are not NetRecon reports of a known schema version.

### Packaging and release
- **Container image** (`Dockerfile`): multi-stage. The build stage (`golang:1.27-alpine`) runs `go mod download && go mod verify`, then builds a static binary (`CGO_ENABLED=0`, `-trimpath`, version via `-ldflags`). The run stage is `gcr.io/distroless/static-debian13:nonroot`: no shell or package manager, CA certificates included for TLS verification, UID 65532. Connect scanning needs no capabilities, so none are added. The image is about 19 MB. The lab's scanner service uses it.
- **Release archives** (`.goreleaser.yaml`): Windows, Linux and macOS for amd64 and arm64, `.zip` on Windows and `.tar.gz` elsewhere, with README, example scope file and schema doc, plus `checksums.txt`. The monorepo's prefixed tags (`netrecon/v1.0.0`) need GoReleaser Pro's monorepo mode, so the OSS edition is used only to build, in snapshot mode with the version from the tag, and `.github/workflows/netrecon-release.yml` publishes `dist/` to a GitHub release for the tag with `gh release create --verify-tag`. Versions below 1.0 and pre-releases are marked as pre-releases.
- **CI** (`.github/workflows/netrecon.yml`) also runs a GoReleaser snapshot build of every archive and builds and smoke-tests the image (runs as `nonroot`, prints its version, exits 2 without a scope file), so packaging breaks are caught before a tag is pushed.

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

- **Unit tests** (table-driven): port list parsing, CIDR expansion, scope decisions, error-to-state classification, banner signatures against fixtures in `testdata/banners/` (generated by `testdata/gen_banners.py`, stored as binary so CRLF endings survive git), DNS answers from a fake resolver, finding rules.
- **Fuzzing**: `FuzzMatch` runs its seed corpus in every `go test`; `go test -fuzz FuzzMatch ./internal/service` searches further.
- **Integration tests** without external network: `net.Listen` on `127.0.0.1:0` for an open port; a port opened and then closed for `closed`; fake SSH, FTP, SMTP, HTTP, Redis and MySQL servers on loopback that speak each protocol's greeting or answer its probe, and record what the client sent; in-test TLS servers using certificates generated with `crypto/x509` (expired, self-signed, wrong host).
- **Race detector**: CI runs `go test -race ./...` on Ubuntu and Windows.
- **Lab tests** (manual, milestone 4 onward): `lab/docker-compose.yml` runs nginx (80, TLS on 443, legacy TLS 1.0/1.1 on 8443, self-signed certificate made at start-up by a one-shot `alpine/openssl` container), openssh-server (port 2222), vsftpd, Redis and MySQL on an `internal: true` network (172.28.0.0/24, allowed by `lab/scope.lab.yaml`). `just lab-scan` cross-compiles a static Linux binary and runs it from a container on the same network, writing `reports/lab.json`.

## Limitations (also in the README)

- Connect scans complete handshakes and are visible in target logs.
- Firewalls that drop packets make closed ports look `filtered`; heavy rate limits on the target can do the same.
- Service identification is banner-based and can be fooled by a service that lies about itself. It opens a second connection to every open port, which also shows up in target logs.
- Banners keep printable ASCII only; non-ASCII text in a greeting becomes spaces.
- Services that wait for the client on ports without a probe (for example PostgreSQL, RDP, SMB) are reported by port-number guess with low confidence.
- TLS inspection reports the version the server negotiated with a client offering TLS 1.0–1.3. A server that would still accept TLS 1.0 from an old client, but prefers 1.3, is not flagged. STARTTLS services are not inspected.
- Chain verification uses the scanning machine's trust store, so results can differ between Windows, Linux and the distroless container.
- IPv6 CIDR expansion is capped to keep target lists reasonable.
