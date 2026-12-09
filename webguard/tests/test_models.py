import pytest
from pydantic import ValidationError

from webguard.models import Finding, Reference, Severity


def _finding(**overrides: object) -> Finding:
    fields: dict[str, object] = {
        "id": "WG-HSTS-MISSING",
        "title": "Strict-Transport-Security header missing",
        "severity": Severity.HIGH,
        "category": "headers",
        "url": "https://example.test/",
        "references": (Reference(standard="OWASP ASVS 5.0", id="3.4.1"),),
    }
    fields.update(overrides)
    return Finding.model_validate(fields)


def test_severity_rank_orders_most_severe_first() -> None:
    ranked = sorted(Severity, key=lambda s: s.rank)
    assert ranked == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]


@pytest.mark.parametrize(
    ("finding_id", "valid"),
    [
        ("WG-HSTS-MISSING", True),
        ("WG-TLS-EXPIRED", True),
        ("WG-", False),
        ("HSTS-MISSING", False),
        ("wg-hsts-missing", False),
        ("WG-HSTS MISSING", False),
    ],
)
def test_finding_id_format(finding_id: str, valid: bool) -> None:
    if valid:
        assert _finding(id=finding_id).id == finding_id
    else:
        with pytest.raises(ValidationError):
            _finding(id=finding_id)


def test_finding_json_round_trip() -> None:
    original = _finding(evidence="no header on https://example.test/")
    data = original.model_dump_json()
    assert '"severity":"high"' in data
    assert Finding.model_validate_json(data) == original


def test_finding_is_immutable() -> None:
    with pytest.raises(ValidationError):
        _finding().title = "changed"  # type: ignore[misc]


def test_cookie_values_are_masked_in_serialized_responses() -> None:
    from tests.helpers import response

    resp = response([("Set-Cookie", "sid=s3cr3t; Path=/; Secure"), ("Server", "nginx")])
    assert "s3cr3t" not in resp.model_dump_json()
    assert resp.model_dump()["headers"] == [
        ("Set-Cookie", "sid=***; Path=/; Secure"),
        ("Server", "nginx"),
    ]
    assert resp.set_cookies == ["sid=s3cr3t; Path=/; Secure"]  # checks still see the real header
