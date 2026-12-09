"""0-100 score and A-F grade from a list of findings.

Start at 100 and subtract a weight per finding by severity. Each category
(headers, cookies, transport, tls, disclosure, exposure) loses at most
CATEGORY_CAP points, so one noisy area cannot zero the score on its own.
Any critical finding forces the grade to F whatever the score, because a
critical finding (exposed .git or .env, no HTTPS, expired certificate)
means an attacker gets something immediately.
"""

from __future__ import annotations

from collections import defaultdict

from webguard.models import Finding, Score, Severity

WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 40,
    Severity.HIGH: 15,
    Severity.MEDIUM: 8,
    Severity.LOW: 3,
    Severity.INFO: 0,
}
CATEGORY_CAP = 40
GRADES: tuple[tuple[int, str], ...] = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))


def grade_for(score: int) -> str:
    return next(letter for minimum, letter in GRADES if score >= minimum)


def score(findings: list[Finding]) -> Score:
    lost: dict[str, int] = defaultdict(int)
    for finding in findings:
        lost[finding.category] += WEIGHTS[finding.severity]
    deductions = {
        category: min(points, CATEGORY_CAP) for category, points in sorted(lost.items()) if points
    }
    value = max(0, 100 - sum(deductions.values()))
    critical = any(f.severity == Severity.CRITICAL for f in findings)
    grade = "F" if critical else grade_for(value)
    return Score(
        score=value,
        grade=grade,
        deductions=deductions,
        capped_by_critical=critical and grade_for(value) != "F",
    )
