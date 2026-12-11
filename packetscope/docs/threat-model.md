# PacketScope threat model

PacketScope reads packet captures and writes reports about them. It sends no traffic, so it cannot harm a network. Its risks run the other way: everything in a capture was chosen by whoever sent the packets, and PacketScope parses it and puts parts of it in front of people, in a terminal, a spreadsheet and a browser. Captures also hold other people's traffic and credentials. This document lists the threats and what the code does about each.

## Assets and trust boundaries

```
 operator ── capture file, flags, rules.yaml ──► PacketScope ──► terminal, JSON, CSV, HTML ──► people, browsers, spreadsheets, CI
                    ▲
                    └── every byte of every packet: untrusted
```

- **Trusted:** the operator, the rules file they wrote, the installed package.
- **Untrusted:** the capture: file headers, record lengths, every packet header and payload, and so every host name, HTTP Host, URL, user agent, TLS server name and DNS name.
- **Assets:** the operator's machine; the people who open the reports; the privacy of the people whose traffic is in the capture.

## Malicious or malformed captures

| Threat | Mitigation |
|---|---|
| Crafted headers or lengths crashing the parser (a TLS record whose lengths lie, an IPv6 header chain that never ends, a truncated record) | Headers are decoded by PacketScope's own decoder with a bounds check before every read; a bad packet is counted as malformed with a reason and analysis goes on. IPv6 extension headers are followed at most 8 deep. The TLS ClientHello parser reads through a bounds-checked cursor and never returns half a name. Both are tested against every truncation of valid packets and random corruption. |
| A file that is not a capture (compressed, empty, another format) | The magic number is checked first: exit code 3 with a clear message, before Scapy is asked to read it. |
| A file cut off mid-record | Read up to the damage, marked `truncated` in every report. Not an error. |
| Memory exhaustion from a huge capture | Packets are streamed, not loaded; one row of about 60 bytes is kept per packet and payloads are never kept. HTTP, TLS and FTP are parsed from single packets (no reassembly buffers). Very large captures should be cut first (`editcap`), as the README says. |
| Arbitrary code through the rules file | YAML is read with `yaml.safe_load` (a test feeds it a `!!python/object` tag); values are validated by Pydantic with unknown keys rejected. |

## Attacks on the people who read the reports

| Threat | Mitigation |
|---|---|
| Terminal escape sequences in a host name or user agent rewriting the operator's terminal | Text from packets is cleaned at extraction: control characters (C0, DEL, C1) become `\xNN` and length is capped (256, 512 for paths). Rich receives it as plain `Text`, never as markup, so `[red]` in a host name stays text. |
| Cross-site scripting through the HTML report (`<script>` in an HTTP Host or TLS server name) | Jinja2 autoescape for the whole template, `StrictUndefined`, no JavaScript in the page, and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'`, so even a missed escape could not run script or load anything. Capture text is never made into a link; only MITRE ATT&CK and CWE references from PacketScope itself are, and the template checks their prefixes. A test renders a capture with hostile names and asserts no tag survives. |
| CSV formula injection (`=HYPERLINK(...)` as a host name, run by Excel when the CSV is opened) | Every cell starting with `=`, `+`, `-`, `@`, tab or carriage return gets a leading `'` (OWASP). A test checks every cell of both CSV files built from a hostile capture. |
| A report leaking where it was made | Reports name the capture file and its SHA-256, not its full path, which could name a user or a case. |

## Privacy of the people in the capture

| Threat | Mitigation |
|---|---|
| Credentials spreading through reports (HTTP Basic, Bearer tokens, form passwords, FTP logins) | Masked at extraction, before anything is stored: usernames keep two characters (`ad***`), passwords and tokens become `****`, form and query fields are listed by name only. Raw values never reach a DataFrame, a finding or a report; a test searches every finding for the secrets in the test capture. |
| Captures committed to the repository by mistake | `.gitignore` ignores `*.pcap`, `*.pcapng` and `*.cap` everywhere except the generated fixtures in `testdata/`, whose addresses all come from the documentation ranges, and the lab captures from this repository's own labs. Reports go to `reports/`, also ignored. |

## The operator's own system

| Threat | Mitigation |
|---|---|
| Needing admin rights or a capture driver | Reading files needs neither: no Npcap, no root, no live capture. The Docker image runs as an unprivileged user (UID 10001) and needs no capabilities. |
| A test suite that reaches the network | A pytest fixture fails any test that opens a non-loopback socket. |
| Dependency tampering | `uv.lock` pins every package with hashes; CI installs with `--locked`, and the Docker image installs from an exported, hash-checked requirements file. |

## Not covered

- Detections are heuristics. An attacker who knows the thresholds can stay under them: scan slowly, add jitter to beacons, encode tunnel data in readable words. Each limit is stated in `docs/detections.md`, and thresholds can be tightened per network.
- Encrypted traffic is judged by its metadata only (server name, timing, sizes), never decrypted.
- No TCP reassembly: a credential or ClientHello split across segments is missed.
