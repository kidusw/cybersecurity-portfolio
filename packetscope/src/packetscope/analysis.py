"""Run the whole pipeline on one capture: read, decode, extract, flows, DNS statistics."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import pandas as pd

from packetscope import dns, flows, frame
from packetscope.extract import Events
from packetscope.reader import CaptureStats, ProgressCallback


@dataclass
class Analysis:
    stats: CaptureStats
    packets: pd.DataFrame  # one row per packet (frame.COLUMNS) plus flow_id
    flows: pd.DataFrame  # one row per flow (flows.COLUMNS)
    events: Events
    dns: dns.DnsStats


def run(
    path: Path,
    progress: ProgressCallback | None = None,
    rare_tlds: frozenset[str] | None = None,
) -> Analysis:
    """Analyze the capture at path. Raises reader.CaptureError for non-captures."""
    events = Events()
    packets, stats = frame.build(path, progress, events)
    flow_table, flow_ids = flows.build(packets, events)
    packets["flow_id"] = flow_ids
    return Analysis(
        stats=stats,
        packets=packets,
        flows=flow_table,
        events=events,
        dns=dns.analyze(events.dns, rare_tlds),
    )
