"""Data models shared by extraction, analysis, rules and reporters.

Skeleton for milestone 0; packet, flow, DNS and report models arrive with
the milestones that produce them (docs/PLAN.md).
"""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """How much a finding matters. Order is significant: see `rank`."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """0 for critical up to 4 for info, for sorting most severe first."""
        return list(Severity).index(self)


class Reference(BaseModel):
    """A pointer into a framework, e.g. MITRE ATT&CK T1046 or CWE-319."""

    model_config = ConfigDict(frozen=True)

    framework: str
    id: str
    url: str | None = None


class Finding(BaseModel):
    """One suspicious pattern, explained with the numbers that triggered it."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(pattern=r"^PS-[A-Z0-9-]+$")
    title: str
    severity: Severity
    explanation: str
    evidence: dict[str, object] = Field(default_factory=dict)
    references: tuple[Reference, ...] = ()
