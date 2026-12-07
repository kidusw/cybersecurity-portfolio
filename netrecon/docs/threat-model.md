# NetRecon threat model

NetRecon sends traffic to other people's machines and parses whatever they send back, so it has two kinds of risk: harm it could do to targets, and harm targets could do to it or to whoever reads its reports. This document lists both and what the code does about each.

## Assets and trust boundaries

```
 operator ── flags, scope.yaml ──► NetRecon ── TCP / TLS / probes ──► target hosts (untrusted)
                                      │  ▲
                                      │  └── banners, certificates, DNS answers (untrusted)
                                      ▼
                         JSON / HTML report ──► people, other tools
```

- **Trusted:** the operator, the scope file they wrote, the binary.
- **Untrusted:** everything a target or a DNS server sends: banners, protocol replies, certificates, DNS records, timing.
- **Assets:** the targets' availability; the operator's machine and network position; the integrity of reports and of anyone who opens them.

## Misuse and harm to targets

| Threat | Mitigation |
|---|---|
| Scanning hosts the operator is not authorized to test (typo, wrong CIDR, a hostname that resolves somewhere unexpected) | Every scan needs a scope file; there is no bypass flag. Targets are checked **before any packet is sent**, and hostnames are resolved first so that the resolved IPs must also be in scope. Overly broad scope entries are rejected (IPv4 wider than /8, IPv6 wider than /32), and one run expands at most 65,536 addresses. Exit code 3 for out-of-scope targets. |
| Flooding a target or network | Conservative defaults (100 connections, 50 new connections per second, 2 s timeout) and hard upper limits (1000 / 1000/s / 30 s). One shared token-bucket limiter covers every dial: port probes, service identification and TLS handshakes. |
| Disrupting services with probes | TCP connect only (no malformed packets). The only application bytes ever sent are `HEAD / HTTP/1.0`, `PING` (Redis) and a standard TLS ClientHello. Nothing writes data, logs in or changes state. Tests assert that a silent service receives zero bytes. |
| Runaway scans that cannot be stopped | Ctrl-C cancels the context; in-flight dials, reads and handshakes return at once and a partial report is written. |

## Attacks from targets on NetRecon and its users

| Threat | Mitigation |
|---|---|
| Terminal escape injection: a banner containing ANSI/OSC sequences that rewrite the operator's terminal | Banners keep printable ASCII only; certificate text and DNS values have control characters stripped. Fuzz test `FuzzMatch` checks no raw byte reaches a report field. |
| Stored XSS in the HTML report via banners, certificate subjects, DNS TXT records | `html/template` escapes every value by context. The page sets `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`, so even a missed escape cannot run script or load anything. It has no JavaScript and no external resources. Tests feed `<script>` and `<img onerror>` payloads through every untrusted field. |
| Memory exhaustion from huge or endless responses | Reads are capped at 1 KiB per service; banners are cut to 256 bytes, certificate fields and DNS values to 256/512. |
| Tarpits: services that accept and never answer, or answer one byte at a time | Every dial, read, write and handshake has a deadline derived from `--timeout`; reads stop 150 ms after the first bytes. Workers are a fixed pool, so a slow host cannot spawn unbounded goroutines. |
| Lying services (a fake `SSH-2.0-OpenSSH` banner) | Accepted limitation: identification is banner-based and reports a confidence, not proof. |
| Malicious certificates (huge chains, odd encodings) | Parsing is Go's `crypto/x509`; the handshake uses `InsecureSkipVerify` only to *inspect*, then verifies separately, and nothing from the certificate is trusted for anything but the report. |
| A hostname whose DNS answer changes between the scope check and the scan (DNS rebinding) | Hostnames are resolved once, during the scope check, and the resolved IPs are what gets dialed. |
| Malicious report files fed to `netrecon report` | Input is size-limited (512 MiB), must decode as the report schema and name `tool: netrecon` and a known `schema_version`; output goes through the same escaping. |

## The operator's own system

| Threat | Mitigation |
|---|---|
| Needing admin rights or raw sockets | Not needed: connect scans only. The container runs as UID 65532 on distroless (no shell) with no added capabilities. |
| Leaking scope files or reports | `scope.yaml` and `reports/` are git-ignored. Reports are created with mode 0600. |
| Supply chain | Three direct dependencies (cobra, x/time/rate, yaml.v3), pinned in `go.sum` and checked with `go mod verify` in the image build. CI runs `golangci-lint` (including gosec), the race detector on Linux and Windows, and builds every release archive. Releases publish SHA-256 checksums. |
| Lab leaking onto the real network | The Docker lab uses an `internal: true` network with no published ports, a lab-only scope file, and no committed passwords (MySQL uses a random root password). |

## Out of scope

- Evading detection: connect scans complete handshakes and are logged by targets. That is intended.
- Authenticated or intrusive checks (logins, vulnerability probes, exploitation).
- Confidentiality of the scan itself on the wire.
