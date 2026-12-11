"""CSV reports: every flow, and every finding, one row each.

Capture data (hostnames, HTTP Hosts, names in explanations) is chosen by
whoever sent the traffic. A cell that starts with = + - @ tab or carriage
return is run as a formula by Excel and LibreOffice (CSV injection, OWASP),
so such cells get a leading apostrophe, which spreadsheets show as text.
A negative number is the one legitimate value starting with "-"; none of
the columns here holds one, so every cell is treated the same.
"""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path

import pandas as pd

from packetscope.models import Report
from packetscope.reporters import write_text

FORMULA_START = ("=", "+", "-", "@", "\t", "\r")

FLOW_COLUMNS = [
    "flow_id",
    "proto",
    "client",
    "client_port",
    "server",
    "server_port",
    "app",
    "service",
    "state",
    "name",
    "first_ts",
    "last_ts",
    "duration_s",
    "packets_c2s",
    "packets_s2c",
    "bytes_c2s",
    "bytes_s2c",
]
FINDING_COLUMNS = ["severity", "rule_id", "title", "explanation", "references", "evidence"]


def safe(value: object) -> str:
    """One cell as text that a spreadsheet will not execute."""
    if value is None or (isinstance(value, float) and value != value):
        return ""
    if value is pd.NA or value is pd.NaT:
        return ""
    text = value.isoformat() if isinstance(value, pd.Timestamp) else str(value)
    return "'" + text if text.startswith(FORMULA_START) else text


def _table(header: list[str], rows: list[list[object]]) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    for row in rows:
        writer.writerow([safe(cell) for cell in row])
    return out.getvalue()


def flows_csv(flows: pd.DataFrame) -> str:
    rows = flows[FLOW_COLUMNS].astype(object).values.tolist()
    return _table(FLOW_COLUMNS, rows)


def findings_csv(report: Report) -> str:
    rows: list[list[object]] = [
        [
            f.severity.value,
            f.rule_id,
            f.title,
            f.explanation,
            "; ".join(r.id for r in f.references),
            json.dumps(f.evidence, sort_keys=True, default=str),
        ]
        for f in report.findings
    ]
    return _table(FINDING_COLUMNS, rows)


def write(report: Report, flows: pd.DataFrame, folder: Path) -> list[Path]:
    paths = [folder / "flows.csv", folder / "findings.csv"]
    write_text(flows_csv(flows), paths[0])
    write_text(findings_csv(report), paths[1])
    return paths
