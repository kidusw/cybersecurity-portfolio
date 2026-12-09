"""Checks: pure functions from an Observation to a list of Findings.

Each module exposes ``check(obs) -> list[Finding]``. `run_all` runs every
module and returns the findings most severe first.
"""

from __future__ import annotations

from collections.abc import Callable

from webguard.checks import cookies, disclosure, exposure, headers, tls, transport
from webguard.models import Finding, Observation

CHECKS: tuple[Callable[[Observation], list[Finding]], ...] = (
    headers.check,
    cookies.check,
    transport.check,
    tls.check,
    disclosure.check,
    exposure.check,
)


def run_all(obs: Observation) -> list[Finding]:
    findings = [f for check in CHECKS for f in check(obs)]
    return sorted(findings, key=lambda f: (f.severity.rank, f.id, f.url))
