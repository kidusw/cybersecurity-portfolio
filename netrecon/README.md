# NetRecon

[![netrecon CI](https://github.com/kidusw/cybersecurity-portfolio/actions/workflows/netrecon.yml/badge.svg)](https://github.com/kidusw/cybersecurity-portfolio/actions/workflows/netrecon.yml)

NetRecon is a concurrent network reconnaissance tool written in Go. It scans an **authorized scope** for open TCP ports, identifies the services behind them, inspects TLS certificates, looks up DNS records, and writes a JSON report for machines and a single-file HTML report for people.

It runs natively on Windows, Linux and macOS without admin rights, and is built to be hard to misuse: every scan needs a scope file, and anything outside it is refused before a single packet is sent.

![HTML report from a scan of the Docker lab](docs/images/html-report.jpg)

## Features

- **TCP connect scanning:** each port is reported open, closed or filtered, with the reason (`syn-ack`, `conn-refused`, `no-response` and so on). No raw sockets, Npcap or root needed.
- **Concurrency with limits:** a fixed worker pool and one shared rate limiter cover every connection: probes, service detection and TLS handshakes. Ctrl-C stops cleanly and still writes a partial report.
- **Service identification:**
  - Banner signatures for SSH, FTP, SMTP, HTTP, Redis and MySQL/MariaDB, with product, version and a confidence level.
  - The only bytes ever sent are `HEAD / HTTP/1.0` and a Redis `PING`.
- **TLS inspection:**
  - Records the protocol version, cipher suite, certificate subject, SANs, key, and chain and hostname verification.
  - Raises findings for expired, not-yet-valid or soon-expiring certificates, self-signed certificates, untrusted chains, hostname mismatches, TLS 1.0/1.1 and weak RSA keys.
  - Identifies the HTTPS server running inside TLS.
- **DNS:** A, AAAA, MX, NS, TXT and PTR records for hostname targets.
- **Reports:**
  - A stable, versioned [JSON schema](docs/report-schema.md).
  - A self-contained HTML report with no JavaScript, a strict CSP, and escaping of everything that came from a scanned host.
  - `netrecon report` turns a saved JSON report into HTML.
- **Safety:** scope enforcement, conservative defaults with hard caps, sanitized banners. See the [threat model](docs/threat-model.md).

## Install

**Release binaries.** Download the archive for your OS from [Releases](https://github.com/kidusw/cybersecurity-portfolio/releases). Check it against `checksums.txt`.

**With Go 1.27+:**

```sh
go install github.com/kidusw/cybersecurity-portfolio/netrecon/cmd/netrecon@latest
```

**Docker.** The image is a static binary on distroless and runs as non-root:

```sh
docker build -t netrecon netrecon/
docker run --rm -v "$PWD/scope.yaml:/scope.yaml:ro" netrecon scan --scope-file /scope.yaml -t 192.0.2.10
```

## Usage

1. Write a scope file listing only what you are allowed to scan. Start from [configs/scope.example.yaml](configs/scope.example.yaml):

   ```yaml
   name: my lab
   allow:
     - 127.0.0.1
     - 192.168.56.0/24
     - scanme.nmap.org   # Nmap's public test host: light scans only
   ```

2. Scan:

   ```sh
   netrecon scan --scope-file scope.yaml -t 127.0.0.1 -p 1-1024
   netrecon scan --scope-file scope.yaml -t 192.168.56.0/24 -p top100 -o report.json
   netrecon scan --scope-file scope.yaml -t scanme.nmap.org -p 22,80 --format html -o scanme.html
   netrecon report --input report.json -o report.html
   ```

   Terminal output from a scan of the [Docker lab](#docker-lab):

   ```
   Scanning 5 host(s) x 9 port(s) = 45 probes, 100 at a time, at up to 50/s (at least 1s)...
   Done in 1.9s: 5 of 5 host(s) reachable; 7 open, 38 closed, 0 filtered
     172.28.0.10
       80/tcp    http   nginx 1.27.5  (high)
       443/tcp   https  nginx 1.27.5  (high)
                 TLS 1.3, TLS_AES_128_GCM_SHA256; CN=web; valid until 2027-12-07; self-signed
       8443/tcp  https  nginx 1.27.5  (high)
                 TLS 1.1, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA; CN=web; valid until 2027-12-07; self-signed
     172.28.0.11
       2222/tcp  ssh  OpenSSH 10.3  (high)
     172.28.0.12
       21/tcp  ftp  (medium)
     172.28.0.13
       6379/tcp  redis  Redis  (high)
     172.28.0.14
       3306/tcp  mysql  MySQL 8.4.13  (high)
     Findings (3):
       [medium] 172.28.0.10:443  Self-signed certificate (TLS-SELF-SIGNED)
       [medium] 172.28.0.10:8443  Self-signed certificate (TLS-SELF-SIGNED)
       [medium] 172.28.0.10:8443  Deprecated TLS version negotiated (TLS-WEAK-VERSION)
   ```

   The full reports from that scan are in [examples/](examples/): [lab-report.json](examples/lab-report.json) and [lab-report.html](examples/lab-report.html).

### Flags (`netrecon scan`)

| Flag | Default | Meaning |
|---|---|---|
| `--scope-file` | (required) | YAML allow-list of hosts and CIDRs |
| `-t, --targets` | (required) | Hosts, IPs or CIDRs, comma-separated or repeated |
| `-p, --ports` | `top100` | `22,80,443`, `1-1024`, `top100`, or a mix |
| `--timeout` | `2s` | Per-connection timeout (max 30s) |
| `--concurrency` | `100` | Simultaneous connections (max 1000) |
| `--rate` | `50` | New connections per second (max 1000) |
| `-o, --output` | stdout | Report file |
| `--format` | `json` | `json` or `html` |
| `--all` | off | Also list closed and filtered ports |
| `--no-service`, `--no-tls`, `--no-dns` | off | Skip service detection, TLS inspection or DNS lookups |

Exit codes: `0` done, `1` runtime error, `2` bad flags/config/scope file, `3` target outside scope, `130` interrupted (partial report written).

## How it works

```
flags + scope.yaml ─► scope check (resolve names, every IP must be allowed) ─► targets × ports
                                                                                   │
                       ┌───────────────── worker pool (--concurrency) ◄────────────┘
                       │   rate limiter (--rate) before every dial
                       ├─► TCP connect ─► open/closed/filtered
                       ├─► if open: banner grab + signatures ─► Service
                       └─► if TLS candidate: handshake, verify chain + hostname ─► TLSInfo, findings
                                                                                   │
DNS lookups for hostname targets ◄─────────── collector (sorted results) ◄─────────┘
                       │
                       └─► JSON (source of truth) / HTML report
```

The code is split into small packages under `internal/`: `config`, `scope`, `orchestrator`, `scanner`, `service`, `tlsinspect`, `dns` and `reporter`. The report types are the only public API (`pkg/models`). The design and the reasons behind it are in [docs/design.md](docs/design.md), and the build plan is in [docs/PLAN.md](docs/PLAN.md). The write-up [How a TCP connect scan works](../writeups/tcp-ip-analysis.md) explains port states and the speed/accuracy trade-offs, with measurements from the lab.

## Docker lab

[lab/docker-compose.yml](lab/docker-compose.yml) runs nginx (HTTP, TLS 1.3 and a deliberately legacy TLS 1.1 port), OpenSSH, vsftpd, Redis and MySQL on an internal-only Docker network. NetRecon scans it from a container on the same network, so no traffic leaves your machine.

```sh
just lab-scan   # starts the lab, builds the image, scans, writes reports/lab.json and reports/lab.html
just lab-down
```

Without `just`:

```sh
docker compose -f lab/docker-compose.yml up -d --wait
docker compose -f lab/docker-compose.yml run --rm --build scanner
go run ./cmd/netrecon report --input reports/lab.json -o reports/lab.html
docker compose -f lab/docker-compose.yml --profile scan down -v
```

## Development

Recipes are in the [justfile](justfile) (`winget install Casey.Just`):

```sh
just build        # bin/netrecon(.exe), version from the latest netrecon/v* tag
just test         # go test ./...
just test-race    # needs cgo (gcc) on Windows
just lint         # golangci-lint
just docker-build
```

The tests never touch the real network:
- Integration tests run fake SSH, FTP, SMTP, HTTP, Redis, MySQL and TLS servers on `127.0.0.1`.
- Certificates are generated in-test.
- DNS goes through a fake resolver.

CI runs on every change under `netrecon/`:
- gofmt, go vet and golangci-lint
- `go test -race` on Ubuntu and Windows
- a GoReleaser snapshot build of every archive
- a build and smoke test of the Docker image

Pushing a `netrecon/vX.Y.Z` tag publishes a release.

## Limitations

- Connect scans complete the TCP handshake, so targets can log them. Service detection and TLS inspection each open one more connection.
- Firewalls that drop packets make closed ports look `filtered`. On Windows, the local firewall can do the same.
- Service identification is banner-based. A service can lie about itself, and services that wait for the client on ports without a probe (PostgreSQL, RDP, SMB) are named from the port number only.
- TLS inspection reports the version that was negotiated. It doesn't enumerate every version or cipher a server would accept, and it doesn't try STARTTLS.
- Certificate trust is judged against the scanning machine's trust store.

## Responsible use

Only scan systems you own or have written permission to test. For practice, use the Docker lab or [scanme.nmap.org](http://scanme.nmap.org/), and keep scans of scanme.nmap.org light.

## License

MIT, see [LICENSE](LICENSE).
