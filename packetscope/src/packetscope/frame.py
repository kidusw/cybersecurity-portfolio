"""Read a capture into a pandas DataFrame of packet metadata, one row per packet.

Payloads are not kept: a row holds header fields and the payload's length.
Column types are pinned in COLUMNS so every analysis step can rely on them
(nullable integers, because an ARP frame has no ports and a fragment has no
transport header).
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

from packetscope import reader
from packetscope.decode import decode
from packetscope.extract import Events, extract
from packetscope.reader import CaptureStats, ProgressCallback

COLUMNS: dict[str, str] = {
    "ts": "datetime64[ns, UTC]",
    "length": "int64",  # bytes on the wire
    "caplen": "int64",  # bytes saved in the capture
    "src_mac": "category",
    "dst_mac": "category",
    "vlan": "UInt16",
    "ip_version": "UInt8",
    "src": "category",
    "dst": "category",
    "ttl": "UInt8",
    "proto": "category",
    "fragment": "bool",
    "sport": "UInt16",
    "dport": "UInt16",
    "tcp_flags": "category",
    "icmp_type": "UInt8",
    "icmp_code": "UInt8",
    "payload_len": "int64",
    "malformed": "category",  # why decoding stopped early; missing when it did not
    "app": "category",  # dns, http, tls, ftp when the payload showed it (extract.py)
}
_DECODED_FIELDS = [
    "src_mac",
    "dst_mac",
    "vlan",
    "ip_version",
    "src",
    "dst",
    "ttl",
    "proto",
    "fragment",
    "sport",
    "dport",
    "tcp_flags",
    "icmp_type",
    "icmp_code",
    "payload_len",
    "malformed",
]


def empty() -> pd.DataFrame:
    return _frame({name: [] for name in COLUMNS})


def _frame(columns: dict[str, list[Any]]) -> pd.DataFrame:
    data: dict[str, Any] = {}
    for name, dtype in COLUMNS.items():
        values = columns[name]
        if name == "ts":
            data[name] = pd.to_datetime(pd.Series(values, dtype="int64"), unit="ns", utc=True)
        else:
            data[name] = pd.Series(values, dtype=dtype)
    return pd.DataFrame(data)


def build(
    path: Path,
    progress: ProgressCallback | None = None,
    events: Events | None = None,
) -> tuple[pd.DataFrame, CaptureStats]:
    """Read and decode every packet in path. Raises reader.CaptureError for non-captures.

    Application events (DNS, HTTP, TLS, FTP) are appended to `events` if given.
    """
    if events is None:
        events = Events()
    stats = CaptureStats(
        path=str(path), format=reader.detect_format(path), size_bytes=path.stat().st_size
    )
    columns: dict[str, list[Any]] = {name: [] for name in COLUMNS}
    ts, length, caplen, app = columns["ts"], columns["length"], columns["caplen"], columns["app"]
    decoded_columns = [(name, columns[name]) for name in _DECODED_FIELDS]
    reasons: Counter[str] = Counter()
    for pkt in reader.read(path, stats, progress):
        d = decode(pkt.linktype, pkt.data)
        app.append(extract(len(ts), pkt.ts_ns, d, pkt.data, events))
        ts.append(pkt.ts_ns)
        length.append(pkt.wirelen or len(pkt.data))
        caplen.append(len(pkt.data))
        for name, column in decoded_columns:
            column.append(getattr(d, name))
        if d.malformed is not None:
            reasons[d.malformed] += 1
    stats.malformed = sum(reasons.values())
    stats.malformed_reasons = dict(reasons.most_common())
    return _frame(columns), stats
