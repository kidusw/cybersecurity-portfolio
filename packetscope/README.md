# PacketScope

PCAP analyzer, written in Python. PacketScope reads a packet capture and answers two questions: who talked to whom, over which protocols, and what in this traffic looks suspicious, and why. Detections are rule-based, configurable in YAML, and every finding explains itself with the numbers behind it.

> **Status: in development (milestone 0: project setup).** The plan is in [docs/PLAN.md](docs/PLAN.md) and the design in [docs/design.md](docs/design.md).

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
