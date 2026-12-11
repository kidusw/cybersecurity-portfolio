"""Reports: the JSON schema (golden), CSV formula safety, HTML escaping."""

from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from markupsafe import escape
from scapy.utils import wrpcap
from typer.testing import CliRunner

from packetscope import analysis, report
from packetscope.cli import app
from packetscope.models import SCHEMA_VERSION, Report, Severity
from packetscope.reporters import csv_report, html, json_report
from packetscope.rules import engine
from packetscope.rules.config import RulesConfig
from tests import captures
from tests.captures import CLIENT, WEB, tcp

RULES_DATA = Path(__file__).resolve().parent.parent / "testdata" / "rules"
GOLDEN = Path(__file__).resolve().parent / "golden" / "cleartext_logins.json"
NOW = datetime(2026, 2, 1, 12, 0, tzinfo=UTC)
runner = CliRunner()

HOSTILE_HOST = '=HYPERLINK("http://evil.test","x")<script>alert(1)</script>'
HOSTILE_SNI = "<img src=x onerror=alert(1)>.example.test"


def build(path: Path, config: RulesConfig | None = None) -> Report:
    config = config or RulesConfig()
    result = analysis.run(path)
    return report.build(result, path, engine.run(result, config), config, now=NOW)


def hostile_capture(tmp_path: Path) -> Path:
    request = f"GET /login?password=x HTTP/1.1\r\nHost: {HOSTILE_HOST}\r\n\r\n".encode()
    pkts = [
        tcp(CLIENT, 42000, WEB, 80, "PA", 0, request),
        *captures.tls(1, 42001, WEB, HOSTILE_SNI),
    ]
    path = tmp_path / "hostile.pcap"
    wrpcap(str(path), sorted(pkts, key=lambda p: float(p.time)))
    return path


# --- report model and JSON -----------------------------------------------------------------


def test_capture_is_identified_by_name_and_hash_not_path() -> None:
    path = RULES_DATA / "cleartext_logins.pcap"
    r = build(path)
    assert r.capture.file_name == "cleartext_logins.pcap"
    assert r.capture.sha256 == hashlib.sha256(path.read_bytes()).hexdigest()
    assert str(RULES_DATA) not in json_report.render(r)


def test_report_contents() -> None:
    r = build(RULES_DATA / "cleartext_logins.pcap")
    assert r.schema_version == SCHEMA_VERSION
    assert r.finding_counts == {
        Severity.CRITICAL: 0,
        Severity.HIGH: 4,
        Severity.MEDIUM: 0,
        Severity.LOW: 1,
        Severity.INFO: 0,
    }
    assert r.flows_total == 3
    assert set(r.rules) == {rule.id for rule in engine.RULES}
    assert r.rules["PS-PORT-SCAN"]["min_ports"] == 20


def test_json_round_trips() -> None:
    r = build(RULES_DATA / "beacon.pcap")
    assert Report.model_validate_json(json_report.render(r)) == r


def _normalized(text: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(text)
    data["tool_version"] = "X"  # the golden file must not change on every version bump
    return data


def test_json_matches_golden_file() -> None:
    """The JSON schema is a contract: a change here must be deliberate.

    To accept a change, rerun with PACKETSCOPE_UPDATE_GOLDEN=1, review the diff
    of tests/golden/, and bump SCHEMA_VERSION if a field was removed or renamed
    or changed meaning (docs/report-schema.md).
    """
    text = json_report.render(build(RULES_DATA / "cleartext_logins.pcap"))
    if os.environ.get("PACKETSCOPE_UPDATE_GOLDEN") == "1":
        data = _normalized(text)
        GOLDEN.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8", newline="\n")
    assert _normalized(text) == json.loads(GOLDEN.read_text(encoding="utf-8"))


def test_schema_doc_lists_every_field() -> None:
    doc = (Path(__file__).resolve().parent.parent / "docs" / "report-schema.md").read_text(
        encoding="utf-8"
    )
    for field in Report.model_fields:
        assert f"`{field}`" in doc, field


# --- CSV -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("=1+1", "'=1+1"),
        ("+cmd", "'+cmd"),
        ("-2", "'-2"),
        ("@SUM(A1)", "'@SUM(A1)"),
        ("\tx", "'\tx"),
        ("\rx", "'\rx"),
        ("example.test", "example.test"),
        (443, "443"),
        (None, ""),
        (float("nan"), ""),
        (pd.NA, ""),
        (pd.Timestamp("2026-01-15T10:00:00Z"), "2026-01-15T10:00:00+00:00"),
    ],
)
def test_safe_cell(value: object, expected: str) -> None:
    assert csv_report.safe(value) == expected


def test_hostile_names_cannot_become_formulas(tmp_path: Path) -> None:
    path = hostile_capture(tmp_path)
    result = analysis.run(path)
    r = report.build(result, path, engine.run(result, RulesConfig()), RulesConfig(), now=NOW)
    flows = list(csv.DictReader(io.StringIO(csv_report.flows_csv(result.flows))))
    names = {row["name"] for row in flows}
    assert "'" + HOSTILE_HOST in names
    for text in (csv_report.flows_csv(result.flows), csv_report.findings_csv(r)):
        for row in csv.reader(io.StringIO(text)):
            for cell in row:
                assert not cell.startswith(csv_report.FORMULA_START), cell


def test_csv_files(tmp_path: Path) -> None:
    r = build(RULES_DATA / "cleartext_logins.pcap")
    result = analysis.run(RULES_DATA / "cleartext_logins.pcap")
    paths = csv_report.write(r, result.flows, tmp_path / "out")
    assert [p.name for p in paths] == ["flows.csv", "findings.csv"]
    findings = list(csv.DictReader(io.StringIO(paths[1].read_text(encoding="utf-8"))))
    assert len(findings) == 5
    assert findings[0]["severity"] == "high"
    assert json.loads(findings[0]["evidence"])["kind"]
    flows = list(csv.DictReader(io.StringIO(paths[0].read_text(encoding="utf-8"))))
    assert len(flows) == 3
    assert list(flows[0]) == csv_report.FLOW_COLUMNS


# --- HTML ----------------------------------------------------------------------------------


def test_html_escapes_capture_text(tmp_path: Path) -> None:
    page = html.render(build(hostile_capture(tmp_path)))
    assert "<script" not in page
    assert "<img" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "&lt;img src=x onerror=alert(1)&gt;" in page


def test_html_has_no_script_and_a_strict_csp() -> None:
    page = html.render(build(RULES_DATA / "cleartext_logins.pcap"))
    assert "<script" not in page.lower()
    assert f'content="{escape(html.CSP)}"' in page
    assert "default-src 'none'" in html.CSP
    assert "script-src" not in html.CSP  # falls back to default-src 'none'


def test_html_links_only_to_references() -> None:
    page = html.render(build(RULES_DATA / "port_scan_vertical.pcap"))
    links = re.findall(r'href="([^"]*)"', page)
    assert links == ["https://attack.mitre.org/techniques/T1046/"]


def test_html_reference_label() -> None:
    page = html.render(build(RULES_DATA / "cleartext_logins.pcap"))
    assert ">CWE-319</a>" in page
    assert "CWE CWE-319" not in page


def test_html_without_findings_or_dns() -> None:
    page = html.render(build(RULES_DATA / "usual_ports.pcap"))
    assert "No findings" in page
    assert "<h2>DNS</h2>" not in page


def test_html_shows_truncation_and_rare_tlds() -> None:
    page = html.render(build(RULES_DATA.parent / "truncated.pcap"))
    assert "ends in the middle of a packet" in page
    assert "TLDs on the rare-TLD list" in html.render(build(RULES_DATA / "dns_dga.pcap"))


def test_html_endpoint_without_port() -> None:
    assert html._endpoint("192.0.2.1", None) == "192.0.2.1"
    assert html._endpoint("2001:db8::1", 53) == "[2001:db8::1]:53"


# --- CLI -----------------------------------------------------------------------------------


def test_json_to_stdout_prints_only_json() -> None:
    result = runner.invoke(app, ["analyze", str(RULES_DATA / "beacon.pcap"), "--json", "-"])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data["findings"][0]["rule_id"] == "PS-BEACON"


def test_cli_writes_every_report(tmp_path: Path) -> None:
    out = tmp_path / "reports"
    args = [
        "analyze",
        str(RULES_DATA / "beacon.pcap"),
        "--json",
        str(out / "r.json"),
        "--html",
        str(out / "r.html"),
        "--csv",
        str(out / "csv"),
        "--fail-on",
        "medium",
    ]
    result = runner.invoke(app, args)
    assert result.exit_code == 1  # --fail-on still applies, after the reports are written
    assert json.loads((out / "r.json").read_text(encoding="utf-8"))["schema_version"] == "1"
    assert (out / "r.html").read_text(encoding="utf-8").startswith("<!DOCTYPE html>")
    assert (out / "csv" / "flows.csv").is_file()
    assert "Findings" in result.stdout
    assert "Wrote" in result.stderr


def test_unwritable_output_is_a_usage_error(tmp_path: Path) -> None:
    blocker = tmp_path / "file"
    blocker.write_text("x", encoding="utf-8")
    capture = str(RULES_DATA / "beacon.pcap")
    result = runner.invoke(app, ["analyze", capture, "--csv", str(blocker)])
    assert result.exit_code == 2
    assert "cannot write report" in result.output
