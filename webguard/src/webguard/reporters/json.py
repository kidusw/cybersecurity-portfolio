"""JSON report writer."""

from __future__ import annotations

from pathlib import Path
from typing import TextIO

from webguard.models import ScanReport


def render(report: ScanReport) -> str:
    return report.model_dump_json(indent=2) + "\n"


def write(report: ScanReport, out: TextIO | Path) -> None:
    text = render(report)
    if isinstance(out, Path):
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
    else:
        out.write(text)
