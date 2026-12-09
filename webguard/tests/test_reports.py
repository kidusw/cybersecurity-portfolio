import json
import os
import re
from pathlib import Path

import pytest
from markupsafe import escape

from tests.sample_report import HOSTILE, build
from webguard.models import SCHEMA_VERSION, ScanReport
from webguard.reporters import html
from webguard.reporters import json as json_report

GOLDEN = Path(__file__).parent / "golden" / "report.json"
SCHEMA = Path(__file__).resolve().parents[1] / "docs" / "report.schema.json"
UPDATE = os.environ.get("WEBGUARD_UPDATE_GOLDEN") == "1"


def schema_text() -> str:
    return json.dumps(ScanReport.model_json_schema(mode="serialization"), indent=2) + "\n"


def test_golden_json_report() -> None:
    # Regenerate after an intended schema change: WEBGUARD_UPDATE_GOLDEN=1 uv run pytest
    text = json_report.render(build())
    if UPDATE:
        GOLDEN.write_text(text, encoding="utf-8", newline="\n")
    assert json.loads(GOLDEN.read_text(encoding="utf-8")) == json.loads(text)


def test_json_schema_doc_is_up_to_date() -> None:
    if UPDATE:
        SCHEMA.write_text(schema_text(), encoding="utf-8", newline="\n")
    assert json.loads(SCHEMA.read_text(encoding="utf-8")) == json.loads(schema_text())


def test_report_round_trips() -> None:
    text = json_report.render(build())
    again = ScanReport.model_validate_json(text)
    assert json_report.render(again) == text
    assert again.schema_version == SCHEMA_VERSION


def test_secrets_never_reach_either_report() -> None:
    report = build()
    for text in (json_report.render(report), html.render(report)):
        assert "s3cr3t-cookie-value" not in text
        assert "env-secret-value" not in text
        assert "hunter2" not in text
        assert "sessionid=***" in text


@pytest.fixture
def page() -> str:
    return html.render(build())


def test_html_has_no_scripts_and_a_strict_csp(page: str) -> None:
    assert "<script" not in page.lower()
    assert HOSTILE not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert f'content="{escape(html.CSP)}"' in page  # quotes become &#39;, as browsers expect
    assert "default-src 'none'" in html.CSP


def test_html_links_only_to_catalogue_references(page: str) -> None:
    hrefs = re.findall(r'href="([^"]*)"', page)
    assert hrefs
    for href in hrefs:
        assert href.startswith(("https://github.com/OWASP/", "https://owasp.org/")), href


def test_html_shows_grade_findings_and_fixes(page: str) -> None:
    report = build()
    assert f"<b>{report.score.grade}</b><span>{report.score.score}/100</span>" in page
    for finding in report.findings:
        assert finding.id in page
    assert "autoindex off;" in page  # nginx fix for the directory listing
    assert "Options -Indexes" in page
    assert 'TLSv1</td><td><span class="bad">accepted</span>' in page


def test_html_for_a_clean_report() -> None:
    report = build().model_copy(update={"findings": []})
    page = html.render(report)
    assert "No findings." in page
