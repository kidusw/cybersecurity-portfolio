import pytest
from pydantic import ValidationError

from packetscope.models import Finding, Reference, Severity


def test_severity_rank_orders_most_severe_first() -> None:
    assert sorted(Severity, key=lambda s: s.rank) == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
        Severity.INFO,
    ]


def test_finding_round_trips() -> None:
    finding = Finding(
        rule_id="PS-PORT-SCAN",
        title="Port scan",
        severity=Severity.MEDIUM,
        explanation="10.0.0.5 tried 100 ports on 10.0.0.9 in 4 s",
        evidence={"ports": 100},
        references=(Reference(framework="MITRE ATT&CK", id="T1046"),),
    )
    assert Finding.model_validate_json(finding.model_dump_json()) == finding


@pytest.mark.parametrize("rule_id", ["port-scan", "WG-HSTS", "PS-", "PS-lower"])
def test_rule_ids_are_validated(rule_id: str) -> None:
    with pytest.raises(ValidationError):
        Finding(rule_id=rule_id, title="x", severity=Severity.LOW, explanation="x")
