# PacketScope

PCAP analyzer, written in Python. PacketScope reads a packet capture and answers two questions: who talked to whom, over which protocols, and what in this traffic looks suspicious, and why. Detections are rule-based, configurable in YAML, and every finding explains itself with the numbers behind it.

> **Status: in development (milestone 4: DNS analysis; detection rules arrive in v0.2.0).** The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

## Usage so far

```powershell
uv run packetscope analyze capture.pcapng
```

prints:

- the capture's format, link type, packet and byte counts, time span, and how many packets could not be decoded and why;
- the protocol mix;
- what the payloads showed: DNS queries and responses (with NXDOMAIN count), HTTP requests, TLS ClientHellos with server names, FTP commands;
- TCP connections by state (established, closed, reset, rejected, unanswered, mid-stream);
- the top talkers and the top flows by bytes (`--top N`, default 10), each flow with client, server, application, state and TLS server name or HTTP Host;
- DNS: per client, queries, peak queries in any minute and NXDOMAIN rate; per domain, distinct names, longest label and the entropy of long labels (how encoded data in DNS names shows up); TLDs on an editable rare-TLD list.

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
