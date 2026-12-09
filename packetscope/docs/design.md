# PacketScope design

This document describes how PacketScope is built and why. The plan and milestones are in [PLAN.md](PLAN.md).

## Goals

1. Read a capture once, streaming, and never crash on bad input.
2. Turn packets into metadata early and drop payloads; everything after that is pandas over metadata.
3. Make every detection explainable: a finding states the numbers and the threshold they crossed.
4. Keep thresholds in YAML so they can be tuned per network without code changes.
5. Test every rule with a capture that must trigger it and one that must not.

## Pipeline

```
capture.pcap(ng)
   │
   ▼
reader.read(path) ── Scapy PcapReader, one packet at a time ──► (index, Packet) or Malformed
   │                                                              (counted, not fatal)
   ▼
extract.packet_meta(pkt) ──► PacketMeta (no payload) + optional app events:
   │                            DnsEvent, HttpRequest, TlsHello, FtpCommand
   ▼
frame.build(rows) ──► packets DataFrame          events lists
   │
   ├─► flows.build(packets)      ──► flows DataFrame (bidirectional 5-tuple)
   ├─► summary.build(packets, flows) ──► Summary (top talkers, conversations, protocols)
   ├─► dns.analyze(dns_events)   ──► DnsStats (per host, per domain)
   └─► rules.run(context, config) ──► list[Finding], each with explanation + evidence
   │
   ▼
Report (Pydantic) ──► terminal (Rich) / JSON / CSV / HTML
```

## Modules

| Module | Responsibility |
|---|---|
| `cli.py` | Typer app: `analyze FILE [--rules] [-o] [--format] [--fail-on] [--top N]`, `rules` (list rules and defaults), `--version` |
| `reader.py` | Open the file, detect pcap/pcapng, stream packets with an error boundary, progress callback. The only module that imports Scapy's reader |
| `extract.py` | One packet in, one `PacketMeta` row plus optional app events out. The only module that touches Scapy layers, so Scapy's missing type hints stay in one place |
| `tlshello.py` | Bounds-checked parser for a TLS ClientHello's SNI from raw bytes (no Scapy TLS layer: it is slow and heavy for one field) |
| `frame.py` | Rows → DataFrame with pinned dtypes |
| `flows.py` | Bidirectional flows and TCP connection state |
| `summary.py` | Top talkers, conversations, protocol and port mix, time span |
| `dns.py` | DNS statistics: rates, NXDOMAIN ratio, label length, entropy, subdomain counts, TLDs |
| `rules/` | `config.py` (YAML → Pydantic with defaults), `engine.py`, one module per rule |
| `reporters/` | `terminal.py` (Rich), `json.py`, `csv.py`, `html.py` + `templates/` |
| `models.py` | All Pydantic models |

## Reading captures

- `scapy.utils.PcapReader` streams records and dissects each with the file's link type. When dissection raises, Scapy falls back to a raw layer instead of failing, and it bounds a lying record length (`caplen`) so a hostile file cannot make it allocate gigabytes. PacketScope adds its own boundary around `extract`: any exception while reading fields marks the packet `malformed`, increments a counter, and reading continues. The report states how many packets were malformed.
- pcap and pcapng are both supported. Milestone 0 has a smoke test that Scapy writes and reads both without Npcap installed, since reading files does not need a capture driver.
- Link types: Ethernet and Linux "cooked" capture (SLL/SLL2, which `tcpdump -i any` produces) and raw IP. Other link types are counted as `unsupported_link` and skipped.
- Progress: a Rich progress bar driven by bytes read versus file size, shown only when stderr is a terminal, so CI logs stay clean.
- Timestamps come from the capture (`pkt.time`, microsecond or nanosecond resolution) and are stored as UTC `datetime64[ns]`.

## Packet metadata

`PacketMeta` per packet: `ts`, `length` (wire length), `src_mac`, `dst_mac`, `ip_version`, `src`, `dst`, `proto` (`tcp`, `udp`, `icmp`, `icmpv6`, `other`), `sport`, `dport`, `tcp_flags` (string like `SA`), `ttl`, `app` (see below), `malformed`. Payload bytes are read only by the app-layer peeks and then discarded.

App-layer peeks run only on the first payload of a packet, with no stream reassembly:

| Event | Recognized by | Fields kept |
|---|---|---|
| `DnsEvent` | UDP or TCP port 53 / 5353 parsed by Scapy's DNS layer | id, qname, qtype, rcode, is_response, answer count, src, dst, ts |
| `HttpRequest` | payload starts with an HTTP/1.x method and contains ` HTTP/1.` | method, host, path (query string dropped), user agent, has_authorization, ts, flow |
| `TlsHello` | TLS record type 22, handshake type 1 | SNI, TLS version offered, ts, flow |
| `FtpCommand` | TCP payload on a flow to port 21 | command, and for USER/PASS only the masked argument |

The application protocol of a packet (`app`) is decided by content first and port second, so HTTP on port 8081 is `http`, and port 443 traffic that is not TLS is flagged by the protocol/port mismatch rule.

## Flows

A flow is the bidirectional 5-tuple `(proto, a_ip, a_port, b_ip, b_port)` with the endpoints in canonical order (the lower `(ip, port)` first), so both directions land in one flow. The **client** is whoever sent the first packet, or the SYN sender when a SYN is seen. Per flow: first/last timestamp, packets and bytes in each direction, application protocol, and for TCP a state:

| State | Seen |
|---|---|
| `established` | SYN, SYN-ACK, ACK |
| `rejected` | SYN answered by RST |
| `unanswered` | SYN only |
| `reset` | established, then RST |
| `closed` | established, then FIN from both sides |
| `midstream` | no SYN in the capture (it started before the capture) |

A new SYN on the same 5-tuple after the previous connection closed starts a new flow (port reuse), so each flow is one connection.

## DNS analysis

Computed per client host and per queried registered domain (the last two labels, or three for known public suffixes such as `co.uk`, from a small bundled list):

- **Query rate:** queries per host per minute (sliding one-minute windows), peak and mean.
- **NXDOMAIN rate:** responses with `rcode=3` divided by responses, per host, with a minimum count so three failed lookups are not "100%".
- **Label length:** longest label in the query name (DNS allows 63 characters per label; tunneling tools pack data close to that).
- **Shannon entropy** of the leftmost label in bits per character: H = −Σ pᵢ log₂ pᵢ over the label's character frequencies. Ordinary hostnames score low; base32/base64 or hex-encoded data scores high. Only labels of at least 16 characters are scored, because entropy is meaningless for short strings.
- **Unique subdomains per parent domain:** tunneling and DGA traffic produce many distinct names under one domain.
- **TLDs:** each queried TLD, checked against a configurable "rare TLD" list.

## Detection rules

Every rule reads the shared analysis context (packets, flows, DNS stats) and its own config block, and returns findings. Each finding has `rule_id`, `severity`, `title`, an `explanation` sentence built from the actual numbers, `evidence` (hosts, ports, counts, first/last time, up to N example flows or names), and references. Default thresholds below are starting points, documented with their reasoning in `docs/detections.md`, and all overridable in YAML.

| Rule ID | Detects | Default logic | Severity | Reference |
|---|---|---|---|---|
| `PS-PORT-SCAN` | Vertical scan (one source, many ports on one host) and horizontal sweep (one source, one port, many hosts) | ≥ 20 distinct destination ports on one host, or ≥ 20 hosts on one port, within 60 s, where most attempts were `rejected`/`unanswered` or opened and closed with no data. Catches both SYN scans and connect scans like NetRecon's | medium | MITRE ATT&CK T1046 |
| `PS-DNS-BURST` | A host making DNS queries far faster than normal | peak ≥ 100 queries per host per minute | low | T1071.004 |
| `PS-DNS-TUNNEL` | Data encoded in DNS names, or DGA lookups | ≥ 20 unique subdomains under one parent with mean leftmost-label entropy ≥ 3.5 bits/char or length ≥ 40; or NXDOMAIN rate ≥ 50% over ≥ 20 responses | high | T1071.004, T1568.002 |
| `PS-BEACON` | Regular check-ins to the same destination | ≥ 8 connections from one client to one `(ip, port)` spread over ≥ 5 minutes, with interval jitter (standard deviation ÷ mean) ≤ 0.15 | medium | TA0011 (T1071) |
| `PS-UNUSUAL-PORT` | Well-known protocols on non-standard ports, and traffic to ports outside an allow list | app protocol does not match the port (HTTP not on 80/8080, TLS not on 443/8443/…) or destination port not in the configured list | low | T1571 |
| `PS-CLEARTEXT-CREDS` | Credentials sent unencrypted | HTTP `Authorization: Basic`, HTTP request bodies or query strings with password-like field names, FTP `USER`/`PASS` | high | CWE-319 |

Beaconing uses the gaps between connection start times. Jitter as a coefficient of variation makes the rule independent of the interval: a 60 s beacon with ±3 s jitter and a 5 s beacon with ±0.25 s both score 0.05. Real malware adds random jitter, so the default threshold is loose; a configurable allow list keeps NTP, update checks and monitoring agents from flooding the report.

Credential masking happens in `extract`, before anything is stored: usernames keep their first two characters (`ad***`), passwords become `****`, and Basic auth is decoded only to apply the same masking. Raw values never reach a DataFrame.

## Reports

- **Terminal:** Rich tables for capture overview, top talkers, protocols, top flows, DNS highlights and findings (most severe first), each finding with its explanation line.
- **JSON:** the Pydantic `Report` with `schema_version`, documented in `docs/report-schema.md` and pinned by a golden test.
- **CSV:** `flows.csv` and `findings.csv`. Cells that start with `=`, `+`, `-`, `@`, tab or carriage return get a leading `'` (CSV formula injection, OWASP).
- **HTML:** single file, Jinja2 autoescape, no JavaScript, CSP `default-src 'none'; style-src 'unsafe-inline'`. Hostnames, URLs and user agents from the capture are shown as text, never as links.

## Error handling and exit codes

| Code | Meaning |
|---|---|
| 0 | Analysis finished |
| 1 | `--fail-on` threshold met (the report is still written) |
| 2 | Usage error: bad flags, unreadable or invalid rules file, file not found |
| 3 | Not a capture PacketScope can read (bad magic, unsupported format) |

A truncated capture is not an error: PacketScope analyzes the packets it could read and the report says the file ended early.

## Dependencies

| Package | Why |
|---|---|
| scapy | Reading and dissecting pcap/pcapng; crafting test captures |
| pandas | Metadata frames, grouping, windows |
| pydantic | Models, rule config validation, JSON report |
| typer, rich | CLI, terminal tables and progress |
| jinja2 | HTML report |
| pyyaml | Rules file |

Dev: pytest, pytest-cov, ruff, mypy, pandas-stubs, types-PyYAML.

## Testing strategy

- **Crafted captures:** tests build packets with Scapy (`Ether()/IP()/TCP(flags="S")`…), write them to `tmp_path` with `wrpcap`, and run the real reader on them, so every test exercises the same path as a real file.
- **Positive and negative captures per rule:** e.g. a vertical scan must trigger `PS-PORT-SCAN`; a busy web client opening 30 connections to one port must not. A 60 s beacon with 5% jitter must trigger `PS-BEACON`; a user browsing irregularly must not.
- **Robustness:** empty file, a non-pcap file, a capture truncated mid-record, a packet with garbage after the IP header, a TLS record whose lengths lie. None may raise.
- **Committed fixtures in `testdata/`:** small captures generated by a script in the repo, plus a lab capture of a NetRecon scan for the end-to-end demo test.
- **Golden JSON** for the report schema.
- **No network:** the conftest socket guard fails any test that opens a non-loopback connection.

## Limitations (also in the README)

- Pure-Python parsing. Full Scapy dissection measured about 4,500 packets per second, so from milestone 2 the link, IP and transport headers are parsed directly from raw records with bounds-checked `struct` unpacking, and Scapy decodes only DNS (see PLAN.md, Limits).
- No TCP reassembly or IP defragmentation: app-layer fields split across segments are missed.
- Encrypted traffic shows metadata and SNI only (and Encrypted Client Hello hides even SNI).
- Heuristic detections with tunable thresholds: they point an analyst at traffic worth reading, they do not prove compromise.
