"""Stream raw packet records out of a pcap or pcapng file without trusting it.

This is the only module that opens captures. It:

- checks the file's magic number itself, so an empty file, a text file or a
  compressed capture gets a clear error instead of Scapy's generic one;
- streams records one at a time with Scapy's raw readers, which only split
  the file into records (fast) and leave the bytes undecoded; decode.py
  reads the headers;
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

from scapy.config import conf  # noqa: E402
from scapy.utils import RawPcapReader  # noqa: E402

from packetscope.decode import LINK_NAMES  # noqa: E402

PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",  # little-endian, microseconds
    b"\xa1\xb2\xc3\xd4",  # big-endian, microseconds
    b"\x4d\x3c\xb2\xa1",  # little-endian, nanoseconds
    b"\xa1\xb2\x3c\x4d",  # big-endian, nanoseconds
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"  # section header block
GZIP_MAGIC = b"\x1f\x8b"
_TRUNCATION_HINTS = ("truncated", "too short", "invalid block")
_READER_PREFIXES = ("Pcap:", "PcapNg:")
_NS = 1_000_000_000

ProgressCallback = Callable[[int, int], None]


class CaptureError(Exception):
    """The file is not a capture PacketScope can read."""


@dataclass(slots=True, frozen=True)
class RawPacket:
    """One record: when it was captured, how long it was on the wire, and its bytes."""

    ts_ns: int  # nanoseconds since the Unix epoch, UTC
    wirelen: int
    linktype: int
    data: bytes


@dataclass
class CaptureStats:
    """What the reader saw, filled in while packets are streamed."""

    path: str
    format: str
    size_bytes: int
    link_types: list[str] = field(default_factory=list)
    packets: int = 0
    wire_bytes: int = 0
    malformed: int = 0  # counted by whoever decodes the packets
    malformed_reasons: dict[str, int] = field(default_factory=dict)
    first_ts: datetime | None = None
    last_ts: datetime | None = None
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)

    @property
    def duration_s(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return (self.last_ts - self.first_ts).total_seconds()


def link_name(code: int) -> str:
    return LINK_NAMES.get(code, f"unsupported ({code})")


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


class _ScapyLog(logging.Handler):
    """Collects Scapy's runtime warnings during one read."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


def _record(reader: Any, data: bytes, meta: Any) -> RawPacket:
    if hasattr(meta, "tshigh"):  # pcapng: a 64-bit count of 1/tsresol seconds
        units = (meta.tshigh << 32) | meta.tslow
        ts_ns = units * _NS // meta.tsresol
        return RawPacket(ts_ns, meta.wirelen, meta.linktype, data)
    fraction = meta.usec if reader.nano else meta.usec * 1000
    return RawPacket(meta.sec * _NS + fraction, meta.wirelen, reader.linktype, data)


def read(
    path: Path,
    stats: CaptureStats | None = None,
    progress: ProgressCallback | None = None,
) -> Generator[RawPacket]:
    """Yield the records in path, updating stats as it goes.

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
    # Scapy rate-limits repeated warnings (conf.warning_threshold, 5 s): the third
    # "packet has been truncated" within 5 s is dropped and the second is prefixed
    # "more ". Reading several truncated captures in one process would then lose
    # the truncation flag, so the limit is off while PacketScope reads.
    threshold, conf.warning_threshold = conf.warning_threshold, 0
    link_codes: set[int] = set()
    span: list[int] = []  # earliest and latest timestamp, in ns
    try:
        # The file is opened here, not by Scapy, so it is closed even when Scapy
        # rejects the header (Scapy leaks its own handle in that case).
        with path.open("rb") as f:
            try:
                reader = RawPcapReader(f)  # type: ignore[arg-type]  # hint says str; file objects work
            except Exception as err:  # Scapy raises its own exception types for bad headers
                raise CaptureError(f"{path} could not be opened as {fmt}: {err}") from None
            for data, meta in reader:
                pkt = _record(reader, data, meta)
                link_codes.add(pkt.linktype)
                _count(stats, pkt, span)
                if progress is not None:
                    progress(f.tell(), stats.size_bytes)
                yield pkt
            if fmt == "pcap":
                link_codes.add(reader.linktype)  # known even when the file has no packets
    finally:
        log.removeHandler(handler)
        log.propagate = propagate
        conf.warning_threshold = threshold
        stats.link_types = sorted({link_name(c) for c in link_codes})
        if span:
            stats.first_ts, stats.last_ts = to_datetime(span[0]), to_datetime(span[1])
        stats.warnings = handler.messages
        # Only the file readers' own messages count: Scapy's DNS layer logs through
        # the same logger while packets are decoded ("... too short" and the like).
        stats.truncated = any(
            m.removeprefix("more ").startswith(_READER_PREFIXES) and hint in m.lower()
            for m in handler.messages
            for hint in _TRUNCATION_HINTS
        )


def _count(stats: CaptureStats, pkt: RawPacket, span: list[int]) -> None:
    stats.packets += 1
    stats.wire_bytes += pkt.wirelen or len(pkt.data)
    if not span:
        span.extend((pkt.ts_ns, pkt.ts_ns))
    elif pkt.ts_ns < span[0]:
        span[0] = pkt.ts_ns
    elif pkt.ts_ns > span[1]:
        span[1] = pkt.ts_ns


def to_datetime(ts_ns: int) -> datetime:
    return datetime.fromtimestamp(ts_ns / _NS, tz=UTC)
