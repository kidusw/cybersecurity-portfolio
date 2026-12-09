# NetRecon v1.0 — Project Plan

NetRecon is a Go CLI that scans an authorized scope for open TCP ports, identifies services, inspects TLS, and writes JSON and HTML reports. Target: v1.0 in about two weeks at 8–12 hours a week, developed natively on Windows, tested on Linux and Windows in CI. It lives in the `netrecon/` folder of the cybersecurity-portfolio monorepo.

## Scope

In scope for v1.0: TCP connect scanning, host reachability, banner-based service identification, DNS lookups, basic TLS certificate inspection, JSON and HTML reports, scope enforcement, Docker image, CI.

Out of scope for v1.0: SYN/raw-packet scanning (needs admin rights and Npcap), UDP scanning, OS fingerprinting, vulnerability checks, any exploitation.

## Safety rules (built in, not optional)

- Every run needs a scope file (`scope.yaml`) listing allowed hosts and CIDRs; targets outside it are refused before any packet is sent.
- Conservative defaults: 100 concurrent connections, 50 connections/second, 2 s timeout.
- Ctrl-C cancels cleanly through `context.Context`.
- Only scan the local Docker lab, `scanme.nmap.org` (light scans only), or systems you have written permission to test.

## Architecture

```
cmd/netrecon (Cobra CLI)
      |
internal/config        -> loads flags + YAML, validates scope
      |
internal/orchestrator  -> builds jobs, runs worker pool, collects results
      |
  +------------------+------------------+----------------+-------------------+
  internal/scanner    internal/service    internal/dns     internal/tlsinspect
  (TCP connect)       (banners, sigs)     (A/AAAA/MX/...)  (handshake, cert)
      |
internal/reporter      -> json.go, html.go (html/template, single file)
      |
pkg/models             -> Target, PortResult, Service, TLSInfo, DNSRecord, Finding, ScanReport
```

## Folder layout (inside the monorepo)

```
cybersecurity-portfolio/
├── .github/workflows/netrecon.yml   (runs only on changes under netrecon/)
└── netrecon/
    ├── cmd/netrecon/main.go
    ├── internal/{config,scope,orchestrator,scanner,service,dns,tlsinspect,reporter}/
    ├── pkg/models/
    ├── configs/scope.example.yaml
    ├── testdata/
    ├── lab/docker-compose.yml
    ├── examples/
    ├── docs/{PLAN.md,design.md,threat-model.md}
    ├── .golangci.yml
    ├── Dockerfile
    ├── justfile
    ├── go.mod
    └── README.md
```

Monorepo notes: each tool keeps its own go.mod / pyproject.toml; CI workflows live in the root `.github/workflows/` with `paths: [netrecon/**]` filters; release tags are prefixed (`netrecon/v1.0.0`) so Go module versioning works; root README links each tool.

## Core data models (pkg/models)

- `Target{Host string; IP net.IP}`
- `PortResult{Target; Port int; State string /* open|closed|filtered */; Latency time.Duration; Service *Service; TLS *TLSInfo}`
- `Service{Name, Product, Version, Banner, Confidence string}`
- `TLSInfo{Version, CipherSuite, Subject, Issuer string; SANs []string; NotBefore, NotAfter time.Time; SelfSigned, Expired bool}`
- `DNSRecord{Type, Name, Value string}` (Name: the address a PTR was looked up for)
- `Finding{ID, Title, Severity, Detail, Target string; Port int}`
- `ScanReport{Tool, Version string; StartedAt, FinishedAt time.Time; Scope []string; Results []PortResult; DNS map[string][]DNSRecord; Findings []Finding}`

Key interface:

```go
type Prober interface {
    Probe(ctx context.Context, t models.Target, port int) models.PortResult
}
```

## Milestones

| # | Milestone | Tasks | Done when | Tag |
|---|---|---|---|---|
| 0 | Setup (day 1) | `go mod init github.com/kidusw/cybersecurity-portfolio/netrecon`; folders; `.golangci.yml`; justfile (build, test, lint); `.github/workflows/netrecon.yml` running gofmt, go vet, golangci-lint, `go test -race ./...` on ubuntu-latest and windows-latest; write `docs/design.md` | CI green on an empty `main.go` | |
| 1 | CLI + config + scope (days 2–3) | Cobra `scan` command: `--targets`, `--ports` (`22,80,443`, `1-1024`, `top100`), `--timeout`, `--concurrency`, `--rate`, `--scope-file`, `-o/--output`, `--format json\|html`; CIDR expansion; scope check | Table-driven tests for port parsing, CIDR expansion, scope rejection | |
| 2 | TCP connect scan (days 4–5) | `net.DialTimeout`; classify open / closed (connection refused) / filtered (timeout); host reachable = any port answered | Integration test opens a `net.Listen` port inside the test and finds it open, and a closed port closed | |
| 3 | Worker pool (days 6–7) | Jobs channel, N workers, results channel, `golang.org/x/time/rate` limiter, context cancellation, progress output | `-race` clean; scanning 1–1024 on localhost finishes and cancels cleanly on Ctrl-C | netrecon/v0.1.0 |
| 4 | Services + DNS (days 8–9) | Read first bytes with a short deadline; send `HEAD / HTTP/1.0` on HTTP ports; signature table (SSH, FTP, SMTP, HTTP, Redis, MySQL); A/AAAA/MX/TXT/NS + reverse lookups | Lab services identified correctly; unit tests on banner fixtures in `testdata/` | netrecon/v0.2.0 |
| 5 | TLS inspection (day 10) | Handshake with `tls.DialWithDialer` (`InsecureSkipVerify` to inspect, then verify the chain separately); record version, cipher, cert fields; findings for expired, self-signed, TLS 1.0/1.1, hostname mismatch | Tests use certs generated in-test with `crypto/x509` | netrecon/v0.3.0 |
| 6 | Reports + release (days 11–14) | Stable JSON schema; single-file HTML report; Dockerfile (multi-stage, distroless, non-root); lab compose file; GoReleaser for Windows/Linux/macOS; README with demo GIF and sample report in `examples/` | Every v1.0 checklist item ticked | netrecon/v1.0.0 |

## Lab for demos (lab/docker-compose.yml)

An internal-only Docker network (`internal: true`, 172.28.0.0/24) with nginx (80; 443 with a self-signed cert; 8443 with legacy TLS 1.0/1.1 so the TLS findings have something to find), openssh-server (2222, the linuxserver image's port), vsftpd (21), redis (6379) and mysql (3306). Run NetRecon in a container on the same network so the scan never leaves your machine: `just lab-up`, `just lab-scan` (report in `reports/lab.json`), `just lab-down`.

## Windows notes

- TCP connect scanning needs no admin rights or Npcap.
- Windows Firewall can make closed ports look "filtered"; document this under Limitations.
- Use `just` (`winget install Casey.Just`) instead of make.

## v1.0 checklist

- [x] Cobra CLI
- [x] Scope file enforcement
- [x] TCP port discovery
- [x] Concurrent worker pool with rate limit
- [x] Configurable timeouts and cancellation
- [x] DNS resolution
- [x] Basic service identification
- [x] TLS certificate inspection
- [x] JSON and HTML reports
- [x] Unit and integration tests (`-race`)
- [x] Docker image + lab compose file
- [x] GitHub Actions CI (Linux + Windows)
- [x] README, sample report (`examples/`) and an HTML report screenshot. The demo GIF was dropped for v1.0: the screenshot shows the output, and `docs/demo.tape` + `just demo` can record one later with VHS.

## Portfolio deliverables

- `netrecon/README.md` with architecture diagram, HTML report screenshot and sample report; linked from the root README. Released as [netrecon/v1.0.0](https://github.com/kidusw/cybersecurity-portfolio/releases/tag/netrecon/v1.0.0).
- Write-up [`writeups/tcp-ip-analysis.md`](../../writeups/tcp-ip-analysis.md) (done): how a TCP connect scan works, open vs closed vs filtered, and how concurrency and timeouts trade speed for accuracy.
