# PacketScope

PCAP analyzer, written in Python. PacketScope reads a packet capture and answers two questions: who talked to whom, over which protocols, and what in this traffic looks suspicious, and why. Detections are rule-based, configurable in YAML, and every finding explains itself with the numbers behind it.

![HTML report for the demo capture: six findings, each with its explanation and ATT&CK or CWE reference](docs/images/html-report.png)

PacketScope only reads capture files: it sends no traffic and needs no capture driver or admin rights. Docs: [detections](docs/detections.md) (every rule, its settings and evidence), [design](docs/design.md), [report schema](docs/report-schema.md), [threat model](docs/threat-model.md), [plan](docs/PLAN.md).

## Usage

```powershell
uv run packetscope analyze capture.pcapng
```

prints:

- the capture's format, link type, packet and byte counts, time span, and how many packets could not be decoded and why;
- the protocol mix;
- what the payloads showed: DNS queries and responses (with NXDOMAIN count), HTTP requests, TLS ClientHellos with server names, FTP commands;
- TCP connections by state (established, closed, reset, rejected, unanswered, mid-stream);
- the top talkers and the top flows by bytes (`--top N`, default 10), each flow with client, server, application, state and TLS server name or HTTP Host;
- DNS: per client, queries, peak queries in any minute and NXDOMAIN rate; per domain, distinct names, longest label and the entropy of long labels (how encoded data in DNS names shows up); TLDs on an editable rare-TLD list;
- **findings**, most severe first, each with the numbers that crossed which threshold and a MITRE ATT&CK or CWE reference.

## Detections

| Rule | Finds | Reference |
|---|---|---|
| `PS-PORT-SCAN` | Many ports probed on one host, or one port on many hosts, by connections that carry no data | T1046 |
| `PS-DNS-BURST` | DNS queries far faster than normal | T1071.004 |
| `PS-DNS-TUNNEL` | Many long or random-looking names under one domain: data encoded in DNS | T1071.004, T1048 |
| `PS-DNS-NXDOMAIN` | Most of a host's lookups failing, as DGA malware's do | T1568.002 |
| `PS-BEACON` | Check-ins to one destination at a steady interval (low jitter) | T1071, T1573 |
| `PS-UNUSUAL-PORT` | A protocol on a port it does not normally use, or non-TLS data on 443 | T1571 |
| `PS-CLEARTEXT-CREDS` | Passwords and tokens sent unencrypted (reported masked) | CWE-319 |

Each rule has a capture that must trigger it and look-alike captures that must not, such as a browser opening 40 connections in a minute (not a scan) or a CDN with 30 long readable names (not a tunnel); they are in [testdata/rules](testdata/rules) and the definitions in [docs/design.md](docs/design.md#detection-rules).

```powershell
uv run packetscope rules                          # the rules and their thresholds
uv run packetscope rules --yaml > rules.yaml      # the defaults, as a file to edit
uv run packetscope analyze capture.pcap --rules rules.yaml
uv run packetscope analyze capture.pcap --fail-on high   # exit code 1 if anything is high or critical
```

Thresholds are starting points, not verdicts: a finding says what was measured so an analyst can judge it, and every threshold, severity and allow list is set in the rules file. Unknown keys in it are errors, so a typo cannot quietly turn a rule off.

Credentials seen in cleartext (HTTP Basic, FTP USER/PASS) are masked before they are stored, and text from the capture is escaped before it is printed. Empty, compressed or non-capture files get a clear error (exit code 3); a file cut off mid-packet is read up to the damage and the report says so.

Headers and TLS ClientHellos are decoded by PacketScope's own bounds-checked parsers (checked against Scapy and fuzzed); DNS by Scapy. Speed is 7,000 to 35,000 packets per second depending on how much of the capture is DNS ([details](docs/PLAN.md#limits-documented-not-hidden)).

## Reports

```powershell
uv run packetscope analyze capture.pcap --html reports/report.html --json reports/report.json --csv reports/csv
uv run packetscope analyze capture.pcap --json -      # JSON on stdout, nothing else
```

- **Terminal:** the tables above and the findings, most severe first.
- **JSON:** everything in one object with a `schema_version` ([schema](docs/report-schema.md)), pinned by a golden-file test.
- **CSV:** `flows.csv` (every flow) and `findings.csv`. Cells that a spreadsheet would run as a formula (`=`, `+`, `-`, `@`) are prefixed with `'`, because host names in a capture are chosen by whoever sent the packets.
- **HTML:** one self-contained file with no JavaScript and a Content-Security-Policy that allows no scripts; capture text is escaped and never made into a link.

Reports name the capture by file name and SHA-256, not its full path. The [examples](examples/) folder has all three made from [testdata/demo.pcap](testdata/demo.pcap): normal office traffic with a port scan, a beacon, a DNS tunnel, DGA lookups, an FTP login and TLS on port 4444 mixed in. It raises exactly those six findings and nothing for the normal traffic.

Exit codes: 0 analysis finished, 1 `--fail-on` threshold met (reports are still written), 2 usage error (bad flag, invalid rules file, unwritable output), 3 not a capture PacketScope can read.

## Docker

```powershell
docker build -t packetscope .
docker run --rm --network none -v "${PWD}:/data:ro" packetscope analyze /data/capture.pcap
```

The image runs as an unprivileged user and needs no network access or capabilities.

## Limits

- Speed: 7,000 to 35,000 packets per second depending on how much of the capture is DNS ([details](docs/PLAN.md#limits-documented-not-hidden)); about 60 MB of memory per million packets.
- No TCP reassembly: an HTTP request or TLS ClientHello split across segments is missed.
- Encrypted traffic is judged by its metadata only (server name, timing, sizes).
- Detections are heuristics: an attacker who knows the thresholds can stay under them. Each finding shows its numbers so an analyst can judge it.

## Development

Needs [uv](https://docs.astral.sh/uv/) (`winget install astral-sh.uv`). uv creates `.venv` with Python 3.12 and installs the locked dependencies; nothing is installed globally. Reading captures needs no Npcap or admin rights.

```powershell
cd packetscope
uv sync
uv run packetscope --version
uv run pytest
```

With [just](https://github.com/casey/just): `just check` runs everything CI runs (ruff, ruff format, mypy, pytest); `just testdata`, `just examples` and `just detections` regenerate the test captures, the example reports and docs/detections.md. Tests fail if the committed captures, the golden JSON or docs/detections.md are stale.

## License

MIT, see [LICENSE](LICENSE).
