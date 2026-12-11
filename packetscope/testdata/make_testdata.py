"""Regenerate the committed test captures in this folder.

    uv run python testdata/make_testdata.py

The files are deterministic: tests/test_testdata.py fails if a committed
capture differs from what this script writes, so change the builders in
tests/captures.py, rerun this, and commit both.
"""

from __future__ import annotations

import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))  # so `tests.captures` imports from a checkout

from scapy.utils import wrpcap, wrpcapng  # noqa: E402

from tests.captures import SCENARIOS, demo, malformed_ip, mixed  # noqa: E402

TRUNCATE_BYTES = 20  # cut the last record short


def write_all(folder: Path) -> list[Path]:
    folder.mkdir(parents=True, exist_ok=True)
    mixed_pcap = folder / "mixed.pcap"
    wrpcap(str(mixed_pcap), mixed())
    wrpcapng(str(folder / "mixed.pcapng"), mixed())
    wrpcap(str(folder / "malformed.pcap"), [*mixed()[:2], malformed_ip()])
    data = mixed_pcap.read_bytes()
    (folder / "truncated.pcap").write_bytes(data[:-TRUNCATE_BYTES])
    wrpcap(str(folder / "demo.pcap"), sorted(demo(), key=lambda p: float(p.time)))
    rules = folder / "rules"
    rules.mkdir(exist_ok=True)
    for name, (build, _) in SCENARIOS.items():
        wrpcap(str(rules / f"{name}.pcap"), sorted(build(), key=lambda p: float(p.time)))
    return sorted(folder.glob("**/*.pcap*"))


if __name__ == "__main__":
    for path in write_all(HERE):
        print(f"wrote {path.relative_to(HERE).as_posix()} ({path.stat().st_size} bytes)")
