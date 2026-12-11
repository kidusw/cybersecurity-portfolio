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
reader.read(path) ── Scapy RawPcapReader, one record at a time ──► RawPacket (ts_ns, wirelen,
   │                                                                   linktype, bytes)
   ▼
decode.decode(linktype, bytes) ──► Decoded header fields, or how far it got and why
   │                                (malformed: counted, never fatal)
   ├─► extract: app events from the payload:
   │      DnsEvent (Scapy's DNS layer), HttpRequest, TlsHello, FtpCommand
   ▼
frame.build(path) ──► packets DataFrame (no payload)      events lists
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
| `reader.py` | Open the file, detect pcap/pcapng, stream raw records (timestamp, wire length, link type, bytes) with Scapy's `RawPcapReader`, detect truncation, progress callback. The only module that opens captures |
| `decode.py` | Bounds-checked decoding of link (Ethernet with VLAN tags, Linux SLL/SLL2, BSD loopback, raw IP), IPv4/IPv6 (options, extension headers, fragments) and TCP/UDP/ICMP headers from bytes. Standard library only; never raises on bad bytes |
| `extract.py` | Application events from payloads (DNS via Scapy; HTTP, TLS ClientHello and FTP parsed directly), text sanitizing and credential masking |
| `analysis.py` | Runs the pipeline for one capture: read, decode, extract, flows |
| `tlshello.py` | Bounds-checked parser for a TLS ClientHello's SNI from raw bytes (no Scapy TLS layer: it is slow and heavy for one field) |
| `frame.py` | Read + decode every packet into a DataFrame with pinned dtypes |
| `flows.py` | Bidirectional flows and TCP connection state |
| `summary.py` | Top talkers, conversations, protocol and port mix, time span |
| `dns.py` | DNS statistics: transactions, per-host rates and NXDOMAIN ratio, per-domain distinct names, label length and entropy, TLDs; bundled lists in `data/` |
| `rules/` | `config.py` (YAML → Pydantic with defaults), `engine.py`, one module per rule |
| `reporters/` | `terminal.py` (Rich), `json.py`, `csv.py`, `html.py` + `templates/` |
| `models.py` | All Pydantic models |

## Reading captures

- `scapy.utils.RawPcapReader` splits the file into records without dissecting them, and it bounds a lying record length (`caplen`) so a hostile file cannot make it allocate gigabytes. PacketScope opens the file itself (so it is closed even when Scapy rejects the header) and checks the magic number first, for clear errors on empty, text and compressed files.
- Why not Scapy's dissection: building Scapy packet objects measured about 4,500 packets per second (24 of 25.6 s for 115,000 packets went to it), and stopping Scapy at layer 4 saved only 10%. `decode.py` reads the same headers from bytes about 11 times faster. Every length field is checked against the bytes actually captured; a header that does not fit stops decoding at that layer and records why (`ipv4 header cut short`, `tcp header length below 20`, ...). The packet is counted as malformed, its row keeps whatever decoded, and reading continues.
- Correctness is pinned against Scapy: tests decode a corpus of crafted packets (VLAN and QinQ, IPv4 options, IPv6 extension headers, fragments, every TCP flag, ICMP errors, ARP) with both and compare every field, then decode every prefix of every corpus packet and 20,000 seeded random corruptions, none of which may raise.
- Edge cases handled the way Wireshark does: Ethernet padding is not payload; a snap length shorter than the packet (`tcpdump -s 96`) is not malformed; IPv4 total length 0 (outgoing packets captured on a host with segmentation offload) means "use the captured length"; non-first fragments have no ports.
- pcap and pcapng are both supported. Milestone 0 has a smoke test that Scapy writes and reads both without Npcap installed, since reading files does not need a capture driver.
- Link types: Ethernet (with up to two VLAN tags), Linux "cooked" capture (SLL/SLL2, which `tcpdump -i any` produces), raw IP (101, 228, 229) and BSD loopback (0). Other link types are named in the overview (`unsupported (147)`) and their packets counted as malformed.
- Progress: a Rich progress bar driven by bytes read versus file size, shown only when stderr is a terminal, so CI logs stay clean.
- Timestamps are computed in integer nanoseconds from the record (pcap seconds plus micro- or nanoseconds; pcapng 64-bit units over the interface's resolution), with no float rounding, and stored as UTC `datetime64[ns]`.

## Packet metadata

One DataFrame row per packet, columns and dtypes pinned in `frame.COLUMNS`: `ts`, `length` (wire), `caplen` (captured), `src_mac`, `dst_mac`, `vlan`, `ip_version`, `src`, `dst`, `ttl`, `proto` (`tcp`, `udp`, `icmp`, `icmpv6`, `arp`, `ip-<n>`, `eth-0x<n>`), `fragment`, `sport`, `dport`, `tcp_flags` (same letters as Scapy, e.g. `SA`), `icmp_type`, `icmp_code`, `payload_len`, `malformed` (the reason, or missing), `app` (`dns`, `http`, `tls`, `ftp` when the payload showed it), and after flow building `flow_id`. Integers are nullable, because an ARP frame has no ports. Repeated strings (addresses, protocol, flags) are categoricals: 115,000 rows take 6.6 MB instead of 43.8 MB as plain strings. Payload bytes are never stored; the app-layer peeks in `extract.py` read them and keep only the fields below.

App-layer peeks run only on the first payload of a packet, with no stream reassembly:

| Event | Recognized by | Fields kept |
|---|---|---|
| `DnsEvent` | UDP or TCP (2-byte length prefix) on port 53 or 5353, decoded by Scapy's DNS layer | id, response or query, qname (lower case, no trailing dot), qtype, rcode, answer count, A/AAAA answer addresses (at most 32) |
| `HttpRequest` | an HTTP/1.x request line (known method, target, `HTTP/1.x`) at the start of a TCP payload, on any port | method, Host, path (query string dropped), User-Agent, Authorization scheme, masked credential (`ad***:****` for Basic, `****` otherwise), names (never values) of password-like query or form fields |
| `TlsHello` | TLS handshake record holding a ClientHello, on any TCP port (`tlshello.py`) | SNI, highest version offered (`supported_versions` wins over the legacy field, GREASE ignored), whether the whole hello was captured |
| `FtpCommand` | client payload to TCP port 21 | command; the argument, masked for USER (`ad***`) and PASS (`****`) |

Every event also records where it came from (packet row, time, addresses, ports), so it joins to its flow. Port-53 payloads too short or too broken for Scapy are counted as `dns_errors`, never raised. Scapy's DNS decoding costs about 145 µs a packet; see PLAN.md, Limits.

Text from a capture is untrusted. `extract.clean()` escapes control characters as `\xNN` (so an ESC byte in a hostname cannot drive the analyst's terminal) and caps lengths (256 characters, 512 for paths). Display layers add their own escaping: the terminal passes capture strings to Rich as plain `Text`, never as markup, so a Host header like `[link=...]` prints literally; the HTML report will rely on Jinja2 autoescape.

The application protocol of a packet (`app`) comes from content, not ports, so HTTP on port 8081 is `http`. Each flow also gets a `service` from its server port (`https` for 443), so a flow whose `app` disagrees with its `service` is what the protocol/port mismatch rule looks for.

## Flows

A flow is the bidirectional 5-tuple `(proto, a_ip, a_port, b_ip, b_port)` with the endpoints in canonical order (the lower `(ip, port)` first), so both directions land in one flow. ICMP and other traffic without ports is grouped per address pair; non-IP frames belong to no flow. Packets are processed in timestamp order, so a capture written slightly out of order still pairs a SYN with its SYN-ACK.

The **client** is the SYN sender when a SYN is seen (the receiver of a SYN-ACK if only that was captured). Otherwise the side on a well-known or listed service port is the server, so a capture that starts mid-connection with the server talking first still names the right client.

Per flow (`flows.COLUMNS`): client and server address and port, first/last time, duration, packets, wire bytes and payload bytes in each direction, SYNs from the client (more than one means retransmissions), `app` (first app label in the flow), `service` (the server port's usual service), `name` (first TLS server name, else HTTP Host), and for TCP a state:

| State | Seen |
|---|---|
| `established` | SYN-ACK from the server, not yet closed (open at the end of the capture) |
| `rejected` | SYN answered by RST from the server: a closed port |
| `unanswered` | SYN, retransmitted or not, never answered: a filtered port or a dead host |
| `reset` | established, then RST |
| `closed` | established, then FIN from both sides |
| `midstream` | no SYN in the capture (it started before the capture) |

A new SYN on the same 5-tuple after the previous connection closed or was reset starts a new flow (port reuse), and so does traffic after 600 s of silence (120 s for UDP and ICMP), so each TCP flow is one connection. A NetRecon connect scan therefore looks like this: open ports `reset` (handshake, then the scanner's RST) with no payload, closed ports `rejected`, filtered ports `unanswered`.

## DNS analysis

`dns.py` turns DNS events into three tables (`DnsStats`): transactions, hosts and domains, plus TLD counts.

**Transactions.** A lookup counts once: packets with the same client, server, query id and name within 5 s of the first one are one transaction (the query, its retransmissions and its answer). A query after the answer, or the same id and name later, is a new lookup, because resolvers and clients reuse ids. A response whose query was not captured still counts. Unsolicited answers (mDNS announcements) have no question and are skipped.

**Names.** Each name is split into a **parent** (registered) domain, a **subdomain** part and a **TLD**, using a small bundled subset of the Public Suffix List (`data/public_suffixes.txt`): `a.b.example.co.uk` has parent `example.co.uk`. The subset also lists hosting platforms whose per-customer names look random (`cloudfront.net`, `azurewebsites.net`, `github.io`, ...), so `d1a2b3....cloudfront.net` is its own domain instead of making `cloudfront.net` look like a tunnel. The full list is not downloaded: analysis never touches the network. Reverse lookups (`in-addr.arpa`, `ip6.arpa`) are marked, because their names are addresses and look numerous and random by design.

Per **client host**:

- **Peak per minute:** the most queries inside any 60-second window, sliding, so a burst across a clock-minute boundary is not split in two. Also the mean over the host's active span.
- **NXDOMAIN rate:** NXDOMAIN answers divided by answered lookups, reported only when the host has at least 10 answered lookups, so three failed lookups are not "100%". The count is always shown.
- **Unique names, parents, longest label, highest entropy.**

Per **parent domain**:

- **Distinct names** below it: tunneling and some DGA families produce many under one domain.
- **Longest label:** DNS allows 63 characters per label; tunneling tools pack data close to that.
- **Shannon entropy** of the first label in bits per character, H = −Σ pᵢ log₂ pᵢ over its character frequencies: `www` scores 0, `abcd` 2, sixteen distinct characters 4, and base32 or base64 data a little over 4. Only labels of at least 16 characters that are part of the subdomain are scored, because entropy says little about short strings. The table shows the mean and maximum.
- **Clients, NXDOMAIN count, most common query type** (TXT and NULL are favoured by tunnels).

Per **TLD**: queries, distinct names and clients, flagged when the TLD is on the rare-TLD list (`data/rare_tlds.txt`, editable, and replaceable from the rules file in milestone 5). The list is a starting point of TLDs often ranked high in abuse reports or cheap to register, not a verdict.

## Detection rules

Each rule is a small module in `rules/` that reads the analysis (packets, flows, DNS statistics, events) and its own settings, and returns findings. A finding has `rule_id`, `severity`, `title`, an `explanation` sentence built from the actual numbers and the thresholds they crossed, `evidence` (hosts, ports, counts, first and last time, up to 100 examples), and references. `rules/engine.py` runs the enabled rules and sorts findings most severe first.

| Rule ID | Detects | Default logic | Severity | Reference |
|---|---|---|---|---|
| `PS-PORT-SCAN` | Vertical scan (one source, many ports on one host) and horizontal sweep (one source, one port, many hosts) | ≥ 20 distinct ports on one host, or ≥ 20 hosts on one port, inside a sliding 60 s window, counting only TCP attempts that carried no data: refused, unanswered, or opened and immediately closed or reset. Catches SYN scans and connect scans like NetRecon's | medium | T1046 |
| `PS-DNS-BURST` | A host making DNS queries far faster than normal | ≥ 100 queries in any 60 s | low | T1071.004 |
| `PS-DNS-TUNNEL` | Data encoded in DNS names | ≥ 20 distinct names under one parent domain, and either mean first-label entropy ≥ 4.0 bits/char, or labels ≥ 40 characters with entropy ≥ 3.5 | high | T1071.004, T1048 |
| `PS-DNS-NXDOMAIN` | Most lookups failing, as DGA malware's do | NXDOMAIN ≥ 50% of ≥ 20 answered lookups by one host | medium | T1568.002 |
| `PS-BEACON` | Regular check-ins to the same destination | ≥ 8 check-ins from one client to one (server, port, protocol) over ≥ 5 minutes, mean gap ≥ 5 s, jitter (standard deviation ÷ mean of the gaps) ≤ 0.15 | medium | T1071, T1573 |
| `PS-UNUSUAL-PORT` | A protocol on a port it does not normally use | the application seen in the payload (HTTP, TLS, DNS, FTP) on a server port outside its expected list; data on 443/8443 that never began with a TLS ClientHello; optionally, any server port outside an allow list | low | T1571 |
| `PS-CLEARTEXT-CREDS` | Credentials sent unencrypted | HTTP `Authorization` (Basic or another scheme), password-like query or form field names, FTP `USER`/`PASS` (anonymous FTP excepted) | high | CWE-319 |

**Why these definitions:**

- **Port scan, "no data".** A busy browser opens hundreds of connections, but it sends data on them; a scan does not. Counting only data-less attempts is what separates the two in the `busy_client` capture. The sliding window keeps a slow trickle of failures over a day from being called a scan; a slow scan can evade it, and `window_s` widens it.
- **DNS tunnel, two paths.** Base32 and base64 data scores 4.4 to 4.7 bits per character and readable hostnames 3.0 to 3.7, so 4.0 separates them. Hex-encoded data scores only 3.6 to 3.8, inside the readable range, so hex is caught by its length instead: readable labels of 40+ characters are rare, and 20 distinct ones under one domain rarer still. Measured values are in the tests.
- **Beaconing, check-ins.** A TCP check-in is a connection start. UDP has no connections, and an implant that reuses its source port stays one long "flow", so a UDP check-in is a burst of client packets (gaps under 1 s merge). Jitter as a coefficient of variation is independent of the interval: a 60 s beacon with ±3 s jitter and a 5 s beacon with ±0.25 s both score 0.05. Implants can add large random jitter to evade this, which is a stated limit. Protocols periodic by design (DNS, NTP, NetBIOS, SSDP, mDNS, LLMNR) are allowed by default, and hosts or ports can be added.
- **Unusual port, from the payload.** The application comes from what the bytes are, not the port number, so a TLS session on 4444 or something that is not TLS on 443 shows up. A flow captured mid-stream is not judged, because its ClientHello was missed.

Credential masking happens in `extract`, before anything is stored: usernames keep their first two characters (`ad***`), passwords and tokens become `****`, and Basic auth is decoded only to apply the same masking. Raw values never reach a DataFrame or a finding; a test searches every finding for the secrets in the test capture.

### Rules file

The rules file is YAML. Every key is optional and overrides only what it names; unknown keys and out-of-range values are errors that name the key (`port_scan.min_port: Extra inputs are not permitted`), so a typo cannot silently turn a rule off. `packetscope rules` lists the rules and their settings, and `packetscope rules --yaml` prints the defaults as a file to edit.

```yaml
port_scan:
  min_ports: 50          # a noisy network
beacon:
  allow_hosts: [192.0.2.30]   # the monitoring server
dns_tunnel:
  allow_domains: [example-cdn.test]
cleartext_creds:
  severity: critical
rare_tlds: [zip, mov, xyz]   # replaces the bundled list
```

### Test captures

`testdata/rules/` holds one capture per scenario, generated by `make_testdata.py`: positive ones must raise exactly their rules, negative ones nothing at all.

| Capture | Must raise |
|---|---|
| `port_scan_vertical` (30-port connect scan: open, closed, filtered) | `PS-PORT-SCAN` |
| `port_sweep` (port 445 on 25 hosts) | `PS-PORT-SCAN` |
| `busy_client` (40 HTTPS connections to 30 servers in a minute, 3 refused) | nothing |
| `beacon` (HTTPS every 60 s ± 2 s, 12 times) | `PS-BEACON` |
| `irregular_visits` (12 visits at human times; NTP every 64 s) | nothing |
| `unusual_ports` (HTTP on 8081, TLS on 4444, non-TLS on 443) | `PS-UNUSUAL-PORT` |
| `usual_ports` (HTTP on 80/8080, TLS on 443/8443, a mid-stream 443 flow) | nothing |
| `cleartext_logins` (FTP login, HTTP Basic, token in a URL, password form) | `PS-CLEARTEXT-CREDS`, and `PS-UNUSUAL-PORT` for the HTTP on 8081 |
| `safe_logins` (anonymous FTP, HTTP without credentials, login over TLS) | nothing |
| `dns_tunnel` (60 base32 TXT lookups) | `PS-DNS-TUNNEL` |
| `dns_hex_tunnel` (30 lookups with 60-character hex labels) | `PS-DNS-TUNNEL` |
| `dns_dga` (40 generated `.xyz` names, all NXDOMAIN) | `PS-DNS-NXDOMAIN` |
| `dns_burst` (150 readable names in 45 s) | `PS-DNS-BURST` |
| `dns_normal` (browsing, a CDN with 30 long readable names, 2 failures) | nothing |

## Reports

- **Terminal:** Rich tables for capture overview, top talkers, protocols, top flows, DNS highlights and findings (most severe first), each finding with its explanation line.
- **JSON:** the Pydantic `Report` with `schema_version`, documented in `docs/report-schema.md` and pinned by a golden test.
- **CSV:** `flows.csv` and `findings.csv`. Cells that start with `=`, `+`, `-`, `@`, tab or carriage return get a leading `'` (CSV formula injection, OWASP).
- **HTML:** single file rendered from the same `Report`, Jinja2 autoescape and `StrictUndefined`, no JavaScript, CSP `default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`. Hostnames, URLs and user agents from the capture are shown as text, never as links; only ATT&CK and CWE references are links, and the template checks their prefixes.
- Every report identifies the capture by file name and SHA-256, not its full path, and records the settings each rule ran with.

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
- **Positive and negative captures per rule:** committed in `testdata/rules/` (table above); every rule has at least one positive capture and there are five negative ones that look a little like attacks.
- **Robustness:** empty file, a non-pcap file, a capture truncated mid-record, a packet with garbage after the IP header, a TLS record whose lengths lie. None may raise.
- **Committed fixtures in `testdata/`:** small captures generated by a script in the repo, plus a lab capture of a NetRecon scan for the end-to-end demo test.
- **Golden JSON** for the report schema.
- **No network:** the conftest socket guard fails any test that opens a non-loopback connection.

## Limitations (also in the README)

- Pure-Python parsing: about 37,000 packets per second to read, decode and tabulate (PLAN.md, Limits). Full Scapy dissection measured 4,500, so headers are parsed from raw records with bounds-checked `struct` unpacking and Scapy decodes only DNS.
- No TCP reassembly or IP defragmentation: app-layer fields split across segments are missed.
- Encrypted traffic shows metadata and SNI only (and Encrypted Client Hello hides even SNI).
- Heuristic detections with tunable thresholds: they point an analyst at traffic worth reading, they do not prove compromise.
