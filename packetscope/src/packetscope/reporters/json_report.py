"""JSON report: the `Report` model, serialized. Schema in docs/report-schema.md."""

from __future__ import annotations

from packetscope.models import Report


def render(report: Report) -> str:
    return report.model_dump_json(indent=2) + "\n"
