import pytest

from webguard.models import Finding, Severity
from webguard.scoring import CATEGORY_CAP, grade_for, score


def f(severity: Severity, category: str = "headers") -> Finding:
    return Finding(id="WG-X", title="x", severity=severity, category=category, url="https://a/")


def test_clean_site_scores_100_a() -> None:
    result = score([])
    assert (result.score, result.grade, result.deductions) == (100, "A", {})
    assert not result.capped_by_critical


def test_info_findings_cost_nothing() -> None:
    assert score([f(Severity.INFO)] * 5).score == 100


def test_weights_add_up() -> None:
    result = score([f(Severity.HIGH), f(Severity.MEDIUM), f(Severity.LOW, "cookies")])
    assert result.score == 100 - 15 - 8 - 3
    assert result.deductions == {"cookies": 3, "headers": 23}
    assert result.grade == "C"


def test_each_category_is_capped() -> None:
    result = score([f(Severity.HIGH)] * 10 + [f(Severity.LOW, "tls")])
    assert result.deductions == {"headers": CATEGORY_CAP, "tls": 3}
    assert result.score == 100 - CATEGORY_CAP - 3


def test_score_never_negative() -> None:
    categories = ["headers", "cookies", "tls", "transport", "disclosure", "exposure"]
    assert score([f(Severity.CRITICAL, c) for c in categories]).score == 0


def test_critical_forces_f() -> None:
    result = score([f(Severity.CRITICAL, "exposure")])
    assert (result.score, result.grade) == (60, "F")
    assert result.capped_by_critical


def test_critical_with_failing_score_is_not_reported_as_capped() -> None:
    result = score([f(Severity.CRITICAL, "exposure"), f(Severity.CRITICAL, "transport")])
    assert (result.score, result.grade) == (20, "F")
    assert not result.capped_by_critical


@pytest.mark.parametrize(
    ("value", "grade"),
    [
        (100, "A"),
        (90, "A"),
        (89, "B"),
        (80, "B"),
        (79, "C"),
        (70, "C"),
        (69, "D"),
        (60, "D"),
        (59, "F"),
        (0, "F"),
    ],
)
def test_grade_boundaries(value: int, grade: str) -> None:
    assert grade_for(value) == grade
