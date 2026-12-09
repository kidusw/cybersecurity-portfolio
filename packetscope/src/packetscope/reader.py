"""Stream packets out of a pcap or pcapng file without trusting it.

This is the only module that opens captures. It:

- checks the file's magic number itself, so an empty file, a text file or a
  compressed capture gets a clear error instead of Scapy's generic one;
- streams packets one at a time with Scapy's PcapReader (memory stays flat);
- counts packets whose link or IP layer could not be decoded as malformed
  instead of failing (Scapy falls back to raw bytes for those);
- notices a file that ends mid-packet: Scapy only logs that, so its log
  messages are captured while reading (and kept off the user's terminal);
- reports progress as bytes read out of the file size.
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Generator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

# Scapy warns at import time that no libpcap/Npcap is installed. PacketScope
# only reads files, which needs neither, so that warning is noise here.
logging.getLogger("scapy.loading").setLevel(logging.ERROR)

from scapy.layers.inet import IP  # noqa: E402
from scapy.layers.inet6 import IPv6  # noqa: E402
from scapy.layers.l2 import CookedLinux, Ether  # noqa: E402
from scapy.packet import Raw  # noqa: E402
from scapy.utils import PcapReader  # noqa: E402

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4",  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1",  # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d",  # big-endian, nanoseconds
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"  # section header block
GZIP_MAGIC = b"\x1f\x8b"

# Link types PacketScope decodes (pcap LINKTYPE_* values).
LINK_TYPES = {
    0: "null",  # BSD loopback
    1: "ethernet",
    101: "raw-ip",
    113: "linux-sll",
    228: "ipv4",
    229: "ipv6",
    276: "linux-sll2",
}
_ETHERTYPE_IP = {0x0800, 0x86DD}
_TRUNCATION_HINTS = ("truncated", "too short", "invalid block")

ProgressCallback = Callable[[int, int], None]


class CaptureError(Exception):
    """The file is not a capture PacketScope can read."""


@dataclass
class CaptureStats:
    """What the reader saw, filled in while packets are streamed."""

    path: str
    format: str
    size_bytes: int
    link_types: list[str] = field(default_factory=list)
    packets: int = 0
    wire_bytes: int = 0
    malformed: int = 0
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)

    @property
    def duration_s(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return (self.last_ts - self.first_ts).total_seconds()


def detect_format(path: Path) -> str:
    """Return "pcap" or "pcapng", or raise CaptureError saying what the file is instead."""
    try:
        with path.open("rb") as f:
            magic = f.read(4)
    except OSError as err:
        raise CaptureError(f"cannot read {path}: {err.strerror or err}") from None
    if not magic:
        raise CaptureError(f"{path} is empty")
    if magic in PCAP_MAGICS:
        return "pcap"
    if magic == PCAPNG_MAGIC:
        return "pcapng"
    if magic.startswith(GZIP_MAGIC):
        raise CaptureError(f"{path} is gzip-compressed; decompress it first")
    raise CaptureError(f"{path} is not a pcap or pcapng file")


def is_malformed(pkt: Any) -> bool:
    """True when the link layer, or an IP layer it announced, could not be decoded."""
    if isinstance(pkt, Raw):
        return True  # Scapy could not decode even the link layer
    for link in (Ether, CookedLinux):
        if link in pkt:
            ethertype = getattr(pkt[link], "type" if link is Ether else "proto", None)
            if ethertype in _ETHERTYPE_IP and IP not in pkt and IPv6 not in pkt:
                return True  # an IP packet that does not parse as IP
    return False


class _ScapyLog(logging.Handler):
    """Collects Scapy's runtime warnings during one read."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


def _link_types(reader: Any, fmt: str) -> list[str]:
    if fmt == "pcap":
        codes = [getattr(reader, "linktype", None)]
    else:  # pcapng: one link type per interface description block seen so far
        codes = [iface[0] for iface in getattr(reader, "interfaces", [])]
    return sorted({LINK_TYPES.get(c, f"unsupported ({c})") for c in codes if c is not None})


def read(
    path: Path,
    stats: CaptureStats | None = None,
    progress: ProgressCallback | None = None,
) -> Generator[Any]:
    """Yield Scapy packets from path, updating stats as it goes.

    Raises CaptureError before yielding anything if the file is not a capture.
    A truncated file is not an error: reading stops at the damage and
    stats.truncated is set.
    """
    fmt = detect_format(path)
    if stats is None:
        stats = CaptureStats(path=str(path), format=fmt, size_bytes=path.stat().st_size)
    log = logging.getLogger("scapy.runtime")
    handler = _ScapyLog()
    log.addHandler(handler)
    propagate, log.propagate = log.propagate, False  # keep Scapy's warnings off the terminal
    try:
        # The file is opened here, not by Scapy, so it is closed even when Scapy
        # rejects the header (Scapy leaks its own handle in that case).
        with path.open("rb") as f:
            try:
                reader = PcapReader(f)  # type: ignore[arg-type]  # hint says str; file objects work
            except Exception as err:  # Scapy raises its own exception types for bad headers
                raise CaptureError(f"{path} could not be opened as {fmt}: {err}") from None
            for pkt in reader:
                _count(stats, pkt)
                if progress is not None:
                    progress(f.tell(), stats.size_bytes)
                yield pkt
            stats.link_types = _link_types(reader, fmt)
    finally:
        log.removeHandler(handler)
        log.propagate = propagate
        stats.warnings = handler.messages
        stats.truncated = any(
            hint in m.lower() for m in handler.messages for hint in _TRUNCATION_HINTS
        )


def _count(stats: CaptureStats, pkt: Any) -> None:
    stats.packets += 1
    stats.wire_bytes += int(getattr(pkt, "wirelen", None) or len(pkt))
    ts = datetime.fromtimestamp(float(pkt.time), tz=UTC)
    if stats.first_ts is None or ts < stats.first_ts:
        stats.first_ts = ts
    if stats.last_ts is None or ts > stats.last_ts:
        stats.last_ts = ts
    if is_malformed(pkt):
        stats.malformed += 1


def scan(path: Path, progress: ProgressCallback | None = None) -> CaptureStats:
    """Read the whole file and return its statistics (milestone 1's analysis)."""
    fmt = detect_format(path)
    stats = CaptureStats(path=str(path), format=fmt, size_bytes=path.stat().st_size)
    for _ in read(path, stats, progress):
        pass
    return stats
