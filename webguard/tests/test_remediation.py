from pathlib import Path

import pytest

from webguard.checks.catalog import CATALOG, spec
from webguard.remediation import SERVERS, SNIPPETS, fixes_for
from webguard.reporters import findings_md

DOCS = Path(__file__).resolve().parents[1] / "docs" / "findings.md"


def test_every_finding_has_nginx_and_apache_snippets() -> None:
    assert set(SNIPPETS) == set(CATALOG)
    for finding_id, fixes in SNIPPETS.items():
        assert set(fixes) == set(SERVERS), finding_id
        for server, text in fixes.items():
            assert text.strip(), (finding_id, server)


def test_findings_carry_their_fixes() -> None:
    finding = spec("WG-TLS-LEGACY-PROTOCOL").finding("https://a/", "TLS 1.0 accepted")
    assert finding.fixes == {
        "nginx": "ssl_protocols TLSv1.2 TLSv1.3;",
        "apache": "SSLProtocol -all +TLSv1.2 +TLSv1.3",
    }


def test_fixes_for_returns_a_copy() -> None:
    fixes = fixes_for("WG-XCTO-MISSING")
    fixes["nginx"] = "changed"
    assert SNIPPETS["WG-XCTO-MISSING"]["nginx"] != "changed"
    assert fixes_for("WG-NOT-A-FINDING") == {}


@pytest.mark.parametrize("finding_id", sorted(CATALOG))
def test_catalogue_documents_every_id(finding_id: str) -> None:
    text = findings_md.render()
    assert f"\n## {finding_id}\n" in text
    assert f"[{finding_id}](#{finding_id.lower()})" in text


def test_docs_findings_md_is_up_to_date() -> None:
    # Regenerate with: uv run webguard findings -o docs/findings.md
    # Compare lines, so a CRLF checkout on Windows does not matter.
    assert DOCS.read_text(encoding="utf-8").splitlines() == findings_md.render().splitlines()
