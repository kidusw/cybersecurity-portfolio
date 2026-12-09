import pytest

from tests.helpers import observation, response
from webguard.checks import headers, run_all
from webguard.models import Finding, Severity

STRICT_CSP = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
GOOD = [
    ("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload"),
    ("Content-Security-Policy", STRICT_CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "strict-origin-when-cross-origin"),
    ("Permissions-Policy", "camera=(), microphone=()"),
]


def ids(findings: list[Finding]) -> list[str]:
    return sorted(f.id for f in findings)


def replace(name: str, value: str | None) -> list[tuple[str, str]]:
    """GOOD headers with one header changed (value) or removed (None)."""
    out = [(k, v) for k, v in GOOD if k.lower() != name.lower()]
    if value is not None:
        out.append((name, value))
    return out


def test_well_configured_site_has_no_findings() -> None:
    assert headers.check(observation(response(GOOD))) == []


def test_no_response_no_findings() -> None:
    assert headers.check(observation(None)) == []


def test_bare_site_gets_every_header_finding() -> None:
    findings = run_all(observation(response([("Content-Type", "text/html")])))
    assert ids(findings) == [
        "WG-CSP-MISSING",
        "WG-FRAMING",
        "WG-HSTS-MISSING",
        "WG-PERMISSIONS-POLICY",
        "WG-REFERRER-POLICY",
        "WG-XCTO-MISSING",
    ]
    # Most severe first.
    assert [f.severity for f in findings] == sorted(
        (f.severity for f in findings), key=lambda s: s.rank
    )
    for f in findings:
        assert f.url == "https://site.test/"
        assert f.evidence
        assert f.remediation
        assert f.references


# --- HSTS ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("value", "expected", "severity"),
    [
        (None, ["WG-HSTS-MISSING"], Severity.HIGH),
        ("max-age=31536000; includeSubDomains", [], None),
        ('MAX-AGE="31536000" ; INCLUDESUBDOMAINS', [], None),
        ("max-age=86400; includeSubDomains", ["WG-HSTS-SHORT"], Severity.MEDIUM),
        ("max-age=0; includeSubDomains", ["WG-HSTS-SHORT"], Severity.MEDIUM),
        ("includeSubDomains", ["WG-HSTS-SHORT"], Severity.HIGH),  # no max-age: ignored
        ("max-age=abc; includeSubDomains", ["WG-HSTS-SHORT"], Severity.HIGH),
        ("max-age=31536000", ["WG-HSTS-NO-SUBDOMAINS"], Severity.LOW),
    ],
)
def test_hsts(value: str | None, expected: list[str], severity: Severity | None) -> None:
    findings = headers.check_hsts(response(replace("Strict-Transport-Security", value)))
    assert ids(findings) == expected
    if severity:
        assert findings[0].severity == severity


def test_hsts_not_checked_over_plain_http() -> None:
    assert headers.check_hsts(response([], url="http://site.test/")) == []


def test_hsts_first_header_wins() -> None:
    resp = response(
        [
            ("Strict-Transport-Security", "max-age=60"),
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
        ]
    )
    assert ids(headers.check_hsts(resp)) == ["WG-HSTS-NO-SUBDOMAINS", "WG-HSTS-SHORT"]


# --- CSP ----------------------------------------------------------------------


def csp_ids(policy_headers: list[tuple[str, str]], body: bytes = b"") -> list[str]:
    resp = response(policy_headers, body=body)
    meta = headers.meta_tags(resp)
    return ids(headers.check_csp(resp, meta.csp))


@pytest.mark.parametrize(
    ("policy", "expected"),
    [
        (STRICT_CSP, []),
        ("default-src 'self'", ["WG-CSP-NO-BASE-URI", "WG-CSP-NO-OBJECT-SRC"]),
        ("frame-ancestors 'none'; object-src 'none'; base-uri 'self'", ["WG-CSP-NO-SCRIPT-SRC"]),
        (
            "script-src 'self' 'unsafe-inline' 'unsafe-eval'; object-src 'none'; base-uri 'none'",
            ["WG-CSP-UNSAFE-EVAL", "WG-CSP-UNSAFE-INLINE"],
        ),
        (
            "script-src 'nonce-abc' 'unsafe-inline' 'strict-dynamic' https:; "
            "object-src 'none'; base-uri 'none'",
            [],
        ),
        ("script-src *; object-src 'none'; base-uri 'none'", ["WG-CSP-WILDCARD"]),
        (
            "script-src https:; object-src 'none'; base-uri *",
            ["WG-CSP-NO-BASE-URI", "WG-CSP-WILDCARD"],
        ),
    ],
)
def test_csp_policies(policy: str, expected: list[str]) -> None:
    assert csp_ids([("Content-Security-Policy", policy)]) == expected


def test_csp_missing_mentions_report_only() -> None:
    resp = response([("Content-Security-Policy-Report-Only", STRICT_CSP)])
    (finding,) = headers.check_csp(resp, [])
    assert finding.id == "WG-CSP-MISSING"
    assert "Report-Only" in finding.evidence


def test_csp_weakness_needs_every_policy_to_be_weak() -> None:
    # The second policy forbids inline script, so the first one's 'unsafe-inline' is moot.
    assert (
        csp_ids(
            [
                ("Content-Security-Policy", "script-src 'self' 'unsafe-inline'"),
                (
                    "Content-Security-Policy",
                    "script-src 'self'; object-src 'none'; base-uri 'none'",
                ),
            ]
        )
        == []
    )


def test_csp_from_meta_tag() -> None:
    body = (
        b'<html><head><meta http-equiv="Content-Security-Policy" '
        b"content=\"script-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'\">"
        b"</head><body></body></html>"
    )
    assert csp_ids([("Content-Type", "text/html; charset=utf-8")], body) == ["WG-CSP-UNSAFE-INLINE"]


def test_meta_tags_ignored_for_non_html() -> None:
    body = b'<meta http-equiv="Content-Security-Policy" content="default-src \'self\'">'
    assert csp_ids([("Content-Type", "application/json")], body) == ["WG-CSP-MISSING"]


# --- X-Content-Type-Options -----------------------------------------------------


@pytest.mark.parametrize(
    ("value", "flagged"),
    [("nosniff", False), (" NoSniff ", False), (None, True), ("sniff", True), ("", True)],
)
def test_xcto(value: str | None, flagged: bool) -> None:
    resp = response(replace("X-Content-Type-Options", value))
    assert bool(headers.check_xcto(resp)) is flagged


# --- Framing ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("hdrs", "severity"),
    [
        ([("Content-Security-Policy", "frame-ancestors 'none'")], None),
        ([("Content-Security-Policy", "frame-ancestors 'self' https://partner.test")], None),
        ([("Content-Security-Policy", "frame-ancestors *")], Severity.MEDIUM),
        ([("Content-Security-Policy", "frame-ancestors https:")], Severity.MEDIUM),
        ([("X-Frame-Options", "DENY")], Severity.INFO),
        ([("X-Frame-Options", "sameorigin")], Severity.INFO),
        ([("X-Frame-Options", "ALLOW-FROM https://a.test")], Severity.MEDIUM),
        ([], Severity.MEDIUM),
        # frame-ancestors in Report-Only does not protect anything
        ([("Content-Security-Policy-Report-Only", "frame-ancestors 'none'")], Severity.MEDIUM),
        # frame-ancestors wins over a weaker X-Frame-Options
        (
            [
                ("Content-Security-Policy", "frame-ancestors 'self'"),
                ("X-Frame-Options", "ALLOWALL"),
            ],
            None,
        ),
    ],
)
def test_framing(hdrs: list[tuple[str, str]], severity: Severity | None) -> None:
    findings = headers.check_framing(response(hdrs))
    if severity is None:
        assert findings == []
    else:
        (finding,) = findings
        assert finding.id == "WG-FRAMING"
        assert finding.severity == severity


def test_framing_meta_csp_does_not_count() -> None:
    body = (
        b'<head><meta http-equiv="Content-Security-Policy" '
        b"content=\"frame-ancestors 'none'\"></head>"
    )
    resp = response([("Content-Type", "text/html")], body=body)
    assert ids(headers.check_framing(resp)) == ["WG-FRAMING"]


# --- Referrer-Policy --------------------------------------------------------------


@pytest.mark.parametrize(
    ("values", "expected"),
    [
        (["strict-origin-when-cross-origin"], None),
        (["no-referrer"], None),
        (["unsafe-url"], Severity.MEDIUM),
        (["no-referrer-when-downgrade"], Severity.LOW),
        ([], Severity.LOW),
        (["bogus"], Severity.LOW),
        # last recognised token wins, across commas and repeated headers
        (["no-referrer, unsafe-url"], Severity.MEDIUM),
        (["unsafe-url, made-up-policy"], Severity.MEDIUM),
        (["unsafe-url", "same-origin"], None),
    ],
)
def test_referrer_policy(values: list[str], expected: Severity | None) -> None:
    resp = response([("Referrer-Policy", v) for v in values])
    findings = headers.check_referrer_policy(resp, [])
    if expected is None:
        assert findings == []
    else:
        assert [f.severity for f in findings] == [expected]


def test_referrer_policy_from_meta() -> None:
    body = b'<head><meta name="referrer" content="no-referrer"></head>'
    resp = response([("Content-Type", "text/html")], body=body)
    meta = headers.meta_tags(resp)
    assert headers.check_referrer_policy(resp, meta.referrer) == []


# --- Permissions-Policy -------------------------------------------------------------


def test_permissions_policy() -> None:
    assert headers.check_permissions_policy(response(GOOD)) == []
    (finding,) = headers.check_permissions_policy(response([("Feature-Policy", "camera 'none'")]))
    assert finding.severity == Severity.INFO
    assert "Feature-Policy" in finding.evidence
