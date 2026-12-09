import re

from webguard.checks.catalog import CATALOG, asvs, top10


def test_every_spec_is_complete() -> None:
    for finding_id, spec in CATALOG.items():
        assert finding_id == spec.id
        assert re.fullmatch(r"WG-[A-Z0-9-]+", spec.id)
        assert spec.title
        assert spec.remediation.endswith((".", ")"))
        assert spec.references, spec.id
        assert any(r.standard == "OWASP Top 10 2025" for r in spec.references)


def test_reference_builders() -> None:
    ref = asvs("3.4.1")
    assert ref.standard == "OWASP ASVS 5.0"
    assert ref.url is not None
    assert ref.url.endswith("0x12-V3-Web-Frontend-Security.md")
    assert asvs("12.1.1").url.endswith("0x21-V12-Secure-Communication.md")  # type: ignore[union-attr]
    assert top10("A02").id == "A02:2025 Security Misconfiguration"
