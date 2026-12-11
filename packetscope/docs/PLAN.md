# PacketScope v1.0: project plan

PacketScope is a Python CLI that reads a packet capture (pcap or pcapng) and answers two questions: **who talked to whom, over what**, and **what in this traffic looks suspicious, and why**. It summarizes hosts, protocols and flows, analyzes DNS, and runs rule-based detections whose thresholds live in a YAML file and whose every finding explains itself in numbers ("47 connections to 203.0.113.9:443, one every 60.2 s, jitter 1.3%"). No machine learning: an analyst must be able to read the rule, reproduce the count, and tune the threshold.

It is the third tool in the cybersecurity-portfolio monorepo, in `packetscope/`, next to NetRecon (Go) and WebGuard (Python), and follows WebGuard's conventions. Target: v1.0 in about two weeks at 8–12 hours a week, developed natively on Windows, tested on Linux and Windows in CI. The headline demo: **PacketScope detects a NetRecon scan in a capture of the NetRecon lab.**

## Scope

In scope for v1.0:

- Streaming read of pcap and pcapng files (Scapy `RawPcapReader` for records, PacketScope's own bounds-checked header decoder), with a Rich progress bar.
- Per-packet metadata (time, addresses, ports, protocol, length, TCP flags) into a pandas DataFrame; payloads are not kept.
- Protocol identification: Ethernet, IPv4/IPv6, TCP, UDP, ICMP, DNS, HTTP/1.x requests, TLS ClientHello SNI.
- Bidirectional 5-tuple flows: packets, bytes, duration, TCP handshake/RST/FIN state, application protocol.
- Summaries: top talkers, top conversations, protocol mix, ports, timeline.
- DNS analysis: queries per host per minute, NXDOMAIN rate, long and high-entropy labels, many unique subdomains under one parent, rare TLDs.
- Detection rules, configurable in YAML: DNS burst, possible DNS tunneling or DGA, port scan (vertical and horizontal), beaconing, unusual or protocol-mismatched ports, cleartext credentials in HTTP/FTP (masked).
- Reports: Rich terminal summary, JSON (versioned schema), CSV (flows, findings), single-file HTML.
- `--fail-on <severity>` for use in pipelines.

Out of scope for v1.0: live capture (it would need Npcap on Windows and admin rights; PacketScope only reads files), TCP stream reassembly beyond single packets, decryption, IP fragment reassembly, ML or anomaly scoring, PCAPs larger than a few million packets (Scapy is the bottleneck; see Limits).

## Safety and privacy rules (built in, not optional)

- **Passive by construction.** PacketScope never sends a packet or opens a network connection. It reads a file. There is no scope file because there is nothing to scope; tests still carry the same socket guard as WebGuard to prove it.
- **Captures are untrusted input.** A capture may be malformed or hostile. Each packet is parsed inside its own error boundary: a packet that fails to dissect is counted as `malformed` and skipped, never a crash. Record lengths are bounded (Scapy already caps a lying `caplen`).
- **Captures contain personal data.** Payloads are never stored or reported beyond the fields a detection needs. Credentials found in cleartext are reported as `user=ad***`, `password=****`. Reports name IPs and hostnames, which is the point, so they are git-ignored by default.
- **Reports are safe to open.** HTML is Jinja2 with autoescape, no JavaScript and a strict CSP (a capture can contain any bytes in a hostname or URL). CSV cells starting with `=`, `+`, `-` or `@` are prefixed with `'` so a spreadsheet does not run them as formulas.
- **Test data is ours.** Fixtures are crafted with Scapy in tests, or captured from this repository's own Docker labs. No third-party captures with real people's traffic are committed.

## Architecture

```
packetscope (Typer CLI)
      |
reader.py              -> raw record stream (RawPcapReader), truncation detection, Rich progress
      |
decode.py              -> bounds-checked link/IP/TCP/UDP/ICMP header decoding, malformed reasons
      |
      +-- frame.py     -> pandas DataFrame of packet metadata (no payload)
      |
extract.py             -> app-layer peeks (DNS via Scapy, HTTP, TLS SNI, FTP)
      |
flows.py               -> bidirectional 5-tuple flows, TCP state, app protocol
summary.py             -> top talkers, conversations, protocol mix, timeline
dns.py                 -> DNS records and per-host / per-domain statistics
      |
rules/                 -> config (YAML -> Pydantic), one module per detection:
  dns_burst  dns_tunnel  port_scan  beaconing  unusual_ports  cleartext_creds
      |
reporters/             -> terminal (Rich), json, csv, html (Jinja2)
      |
models.py              -> Pydantic: PacketMeta, Flow, DnsEvent, Finding, Severity, Summary, Report
```

The capture is read once. Everything after decoding works on recorded metadata, so analysis and rules are pure functions over DataFrames and are tested with small crafted captures, never live traffic.

## Folder layout (inside the monorepo)

```
cybersecurity-portfolio/
├── .github/workflows/packetscope.yml   (runs only on changes under packetscope/)
└── packetscope/
    ├── src/packetscope/{cli,reader,extract,frame,flows,summary,dns,models}.py
    ├── src/packetscope/rules/          (config + one module per rule; default rules.yaml)
    ├── src/packetscope/reporters/      (terminal, json, csv, html + templates/)
    ├── tests/                          (unit tests; captures crafted with Scapy in tmp_path)
    ├── testdata/                       (small committed captures + the script that makes them)
    ├── configs/rules.example.yaml
    ├── lab/                            (captures a NetRecon scan of the NetRecon lab)
    ├── examples/                       (sample reports)
    ├── docs/{PLAN.md,design.md,threat-model.md,detections.md,report-schema.md}
    ├── pyproject.toml, uv.lock, .python-version
    ├── justfile
    └── README.md
```

## Tech stack

- Python 3.12+, managed with **uv** (venv in `packetscope/.venv`, locked `uv.lock`; nothing installed globally).
- **Scapy** for reading and dissecting captures, and for crafting test captures.
- **pandas** for packet metadata and aggregations.
- **Pydantic v2** for models, rule configuration and the JSON report.
- **Typer** for the CLI, **Rich** for terminal output and progress.
- **Jinja2** for the HTML report, **PyYAML** for rules.
- Dev: pytest, pytest-cov, ruff, mypy (strict; Scapy ships no type hints, so it is wrapped in one module).
- No Npcap or admin rights needed: reading files does not use a capture driver.

## Milestones

| # | Milestone | Deliverables | Done when | Tag |
|---|---|---|---|---|
| 0 | Setup (day 1) | `pyproject.toml` (uv), `src/packetscope` with `packetscope --version`, models skeleton, ruff + mypy + pytest config, socket guard, justfile, CI workflow (ruff, ruff format --check, mypy, pytest on Ubuntu + Windows, Python 3.12 + 3.13, build); `docs/PLAN.md`, `docs/design.md`; smoke test that Scapy writes and reads pcap and pcapng without Npcap | CI green on the skeleton | |
| 1 | Reader (days 2–3) | `packetscope analyze FILE`: streaming `PcapReader`, pcap and pcapng, per-packet error boundary (`malformed` count), Rich progress (only on a terminal), packet/byte/time-span counts; test-data script and first fixtures in `testdata/` | Truncated, empty, non-pcap and malformed-packet files handled without crashing; tests for each | |
| 2 | Metadata (days 3–4) | Own bounds-checked header decoder over raw records (decision from the milestone 1 review); one DataFrame row per packet (time, L2/L3/L4 addresses, ports, protocol, lengths, TCP flags); top talkers and protocol mix in the terminal | Decoder agrees with Scapy on a crafted corpus and survives every truncation and random corruption; DataFrame dtypes pinned; speed re-measured | |
| 3 | Protocols + flows (days 5–6) | DNS queries/answers (qname, qtype, rcode), HTTP/1.x request line and Host, TLS ClientHello SNI (own parser over raw bytes, bounds-checked), FTP commands; bidirectional 5-tuple flows with handshake/RST/FIN state and app protocol | Flow tests incl. both directions, port reuse, a flow with no SYN; SNI parser fuzzed with truncated records | packetscope/v0.1.0 |
| 4 | DNS analysis (days 7–8) | Queries per host per minute, NXDOMAIN rate per host, label length and Shannon entropy, unique subdomains per parent domain, rare TLD list (YAML) | Statistics tests from crafted DNS captures with known answers | |
| 5 | Detections (days 9–11) | Rule engine with YAML config and defaults; rules: DNS burst, DNS tunneling/DGA, port scan (vertical/horizontal; connect and SYN scans), beaconing (interval regularity), unusual ports and protocol/port mismatch, cleartext credentials (HTTP Basic, form fields, FTP USER/PASS; masked). Each finding: rule ID, severity, explanation with the numbers, evidence (hosts, ports, times), MITRE ATT&CK / CWE reference | **Every rule has a positive and a negative test capture.** (The real NetRecon-lab capture moved to milestone 6; a crafted connect scan that behaves like NetRecon's stands in.) | packetscope/v0.2.0 |
| 6 | Reports + release (days 12–14) | Rich terminal report, JSON (versioned schema, golden test), CSV (flows, findings; formula-safe), HTML (Jinja2, autoescape, CSP, no JS); `--fail-on`; `docs/detections.md` generated from the rules; threat model; Dockerfile; release workflow on tag; README with screenshot and sample reports | A capture of a NetRecon scan of the NetRecon lab triggers the port-scan rule and nothing else noisy; every v1.0 checklist item ticked | packetscope/v1.0.0 |

Each milestone ends with ruff, ruff format, strict mypy and pytest passing locally and in CI.

## Limits (documented, not hidden)

- Speed, measured on the development laptop with the same 115,000-packet (9.7 MB) capture:
  - Milestone 1, full Scapy dissection: 25.6 s, about 4,500 packets per second; 24.2 s of it was Scapy building packet objects, and stopping Scapy at layer 4 saved only 10%.
  - Milestone 2, Scapy's raw record reader plus PacketScope's own header decoder (decision from the milestone 1 review): 3.1 s to read, decode and build the DataFrame, about 37,000 packets per second; 5.7 s for the whole `analyze` command including Python start-up.
  - Milestone 3, adding application events and flows: 6.75 s to read, decode, extract and tabulate, plus 0.5 s for 10,004 flows, about 16,000 packets per second. The capture is 22% DNS, and Scapy's DNS decoding (about 145 µs a packet) is more than half of that time; HTTP, TLS and FTP parsing is cheap. Expect about 7,000 packets per second for a capture that is all DNS and about 35,000 for one with little DNS.
  - So a 1-million-packet capture takes between half a minute and two and a half minutes depending on its DNS share. If DNS-heavy captures matter, a hand-written DNS parser (like `tlshello.py`) would remove most of the DNS cost.
- Memory: one metadata row per packet, about 60 bytes with categorical columns (6.6 MB for 115,000 packets), so about 60 MB per million packets. Payloads are never kept. Larger captures can be cut first with `editcap`/`tshark`.
- Single-packet inspection: an HTTP request or TLS ClientHello split across TCP segments is not reassembled, so a few may be missed.
- Detections are heuristics with thresholds. Each finding says which numbers crossed which threshold so an analyst can judge it, and the thresholds are tunable per network.

## v1.0 checklist

- [x] Typer CLI (`analyze`, `rules`, `--version`, `--fail-on`)
- [x] Streaming pcap/pcapng reader with error boundary and progress
- [x] Packet metadata DataFrame
- [x] DNS, HTTP, TLS SNI and FTP extraction
- [x] Bidirectional flows with TCP state
- [x] Summaries: top talkers, conversations, protocol mix
- [x] DNS analysis
- [x] Seven detection rules (DNS tunneling and DGA became two), YAML-configurable, each with positive and negative test captures
- [x] Cleartext credentials masked everywhere
- [x] Terminal, JSON, CSV and HTML reports
- [ ] NetRecon-scan demo capture detected (on hold since 2026-12-11: it needs a tcpdump container image, and resumes after GitLeakGuard)
- [x] GitHub Actions CI (Linux + Windows)
- [x] README, sample reports, HTML report screenshot

## Portfolio deliverables

- `packetscope/README.md` with architecture diagram, screenshot and sample reports; linked from the root README.
- `docs/detections.md`: every rule with what it detects, its default thresholds, why those values, false-positive cases and ATT&CK mapping.
- A short write-up on detecting port scans and beaconing from packet metadata, building on [the TCP connect scan write-up](../../writeups/tcp-ip-analysis.md).
