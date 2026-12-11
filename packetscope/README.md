# PacketScope

PCAP analyzer, written in Python. PacketScope reads a packet capture and answers two questions: who talked to whom, over which protocols, and what in this traffic looks suspicious, and why. Detections are rule-based, configurable in YAML, and every finding explains itself with the numbers behind it.

> **Status: in development (v0.2.0: summaries and detection rules; JSON, CSV and HTML reports arrive in v1.0.0).** The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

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

## Development

Needs [uv](https://docs.astral.sh/uv/) (`winget install astral-sh.uv`). uv creates `.venv` with Python 3.12 and installs the locked dependencies; nothing is installed globally. Reading captures needs no Npcap or admin rights.

```powershell
cd packetscope
uv sync
uv run packetscope --version
uv run pytest
```

With [just](https://github.com/casey/just): `just check` runs everything CI runs (ruff, ruff format, mypy, pytest).

## License

MIT, see [LICENSE](LICENSE).
