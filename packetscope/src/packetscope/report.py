"""Build the `Report` that every output format is rendered from."""

from __future__ import annotations

import hashlib
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from packetscope import __version__, summary
from packetscope.analysis import Analysis
from packetscope.models import CaptureInfo, Finding, Report, Severity
from packetscope.reader import CaptureStats
from packetscope.rules import engine
from packetscope.rules.config import RulesConfig

CHUNK = 1 << 20


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def capture_info(stats: CaptureStats, path: Path) -> CaptureInfo:
    return CaptureInfo(
        file_name=path.name,
        sha256=sha256(path),
        format=stats.format,
        size_bytes=stats.size_bytes,
        link_types=tuple(stats.link_types),
        packets=stats.packets,
        wire_bytes=stats.wire_bytes,
        malformed=stats.malformed,
        malformed_reasons=dict(stats.malformed_reasons),
        first_seen=stats.first_ts,
        last_seen=stats.last_ts,
        duration_s=stats.duration_s,
        truncated=stats.truncated,
    )


def build(
    analysis: Analysis,
    path: Path,
    findings: list[Finding],
    config: RulesConfig,
    top: int = 10,
    now: datetime | None = None,
) -> Report:
    counts = Counter(f.severity for f in findings)
    return Report(
        tool_version=__version__,
        generated_at=now or datetime.now(UTC),
        capture=capture_info(analysis.stats, path),
        finding_counts={s: counts.get(s, 0) for s in Severity},
        findings=tuple(findings),
        protocols=tuple(summary.protocol_mix(analysis.packets)),
        applications=summary.applications(analysis.events),
        connection_states=summary.connection_states(analysis.flows),
        flows_total=len(analysis.flows),
        top_talkers=tuple(summary.top_talkers(analysis.packets, top)),
        top_flows=tuple(summary.top_flows(analysis.flows, top)),
        dns_hosts=tuple(summary.dns_hosts(analysis.dns, top)),
        dns_domains=tuple(summary.dns_domains(analysis.dns, top)),
        rare_tlds=tuple(summary.rare_tlds(analysis.dns)),
        rules={
            rule.id: engine.settings(config, rule).model_dump(mode="json") for rule in engine.RULES
        },
    )
