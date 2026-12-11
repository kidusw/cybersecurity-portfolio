"""What every rule shares: its description, references and finding builder."""

from __future__ import annotations

import ipaddress
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import pandas as pd

from packetscope.analysis import Analysis
from packetscope.models import Finding, Reference
from packetscope.rules.config import RuleConfig


def attack(technique: str) -> Reference:
    path = technique.replace(".", "/")
    return Reference(
        framework="MITRE ATT&CK", id=technique, url=f"https://attack.mitre.org/techniques/{path}/"
    )


def cwe(number: int) -> Reference:
    return Reference(
        framework="CWE",
        id=f"CWE-{number}",
        url=f"https://cwe.mitre.org/data/definitions/{number}.html",
    )


@dataclass(frozen=True)
class Rule:
    id: str
    key: str  # the RulesConfig field (and YAML key) holding its settings
    title: str
    detects: str  # one sentence for `packetscope rules` and the docs
    references: tuple[Reference, ...]
    check: Callable[[Analysis, Any], list[Finding]]
    evidence: dict[str, str]  # evidence key -> meaning, for docs/detections.md
    module_doc: str | None = None  # how it works, for docs/detections.md

    def finding(
        self,
        config: RuleConfig,
        explanation: str,
        evidence: dict[str, object],
        title: str | None = None,
        references: tuple[Reference, ...] | None = None,
    ) -> Finding:
        return Finding(
            rule_id=self.id,
            title=title or self.title,
            severity=config.severity,
            explanation=explanation,
            evidence=evidence,
            references=self.references if references is None else references,
        )


def iso(ts: Any) -> str:
    """A pandas or datetime timestamp as ISO 8601 UTC with millisecond precision."""
    return str(pd.Timestamp(ts).tz_convert("UTC").isoformat(timespec="milliseconds"))


def as_int(value: object) -> int:
    """A port or count from a pandas group key (typed Hashable) as int."""
    if isinstance(value, int):
        return value
    return int(str(value))


def endpoint(address: str, port: int | None) -> str:
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def seconds(value: float) -> str:
    """A duration in words an analyst reads at a glance."""
    if value < 120:
        return f"{value:.1f} s"
    if value < 7200:
        return f"{value / 60:.1f} min"
    return f"{value / 3600:.1f} h"


def times(n: int) -> str:
    return {1: "once", 2: "twice"}.get(n, f"{n:,} times")


def address_key(address: str) -> tuple[int, int]:
    """Sort addresses numerically (IPv4 before IPv6); anything else last."""
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return (9, 0)
    return (ip.version, int(ip))


def plural(n: int, word: str, words: str | None = None) -> str:
    return f"{n:,} {word if n == 1 else (words or word + 's')}"
