import pytest

from tests.helpers import observation, response
from webguard.checks import cookies
from webguard.models import Fetch, Observation, RedirectHop, Severity


def check(set_cookies: list[str], url: str = "https://site.test/") -> dict[str, str]:
    resp = response([("Set-Cookie", c) for c in set_cookies], url=url)
    return {f.id: f.evidence for f in cookies.check(observation(resp))}


def test_well_configured_session_cookie() -> None:
    assert check(["__Host-session=abc; Path=/; Secure; HttpOnly; SameSite=Lax"]) == {}


def test_bare_session_cookie_gets_every_finding() -> None:
    found = check(["PHPSESSID=abc123; path=/"])
    assert sorted(found) == [
        "WG-COOKIE-NO-HTTPONLY",
        "WG-COOKIE-NO-PREFIX",
        "WG-COOKIE-NO-SAMESITE",
        "WG-COOKIE-NO-SECURE",
    ]
    for evidence in found.values():
        assert "abc123" not in evidence  # values never leak into reports
        assert "PHPSESSID=***" in evidence


def test_non_session_cookie_only_needs_secure_and_samesite() -> None:
    assert sorted(check(["theme=dark"])) == ["WG-COOKIE-NO-SAMESITE", "WG-COOKIE-NO-SECURE"]


def test_secure_not_required_over_plain_http() -> None:
    assert "WG-COOKIE-NO-SECURE" not in check(["theme=dark; SameSite=Lax"], url="http://site.test/")


def test_csrf_token_is_not_session_like() -> None:
    assert check(["XSRF-TOKEN=abc; Secure; SameSite=Strict"]) == {}


def test_samesite_none_without_secure_is_medium() -> None:
    resp = response([("Set-Cookie", "track=1; SameSite=None")], url="http://site.test/")
    (finding,) = cookies.check(observation(resp))
    assert finding.id == "WG-COOKIE-NO-SAMESITE"
    assert finding.severity == Severity.MEDIUM


def test_findings_are_aggregated_per_rule() -> None:
    found = check(["a=1", "b=2", "c=3; Secure; SameSite=Lax"])
    assert found["WG-COOKIE-NO-SECURE"] == "a=*** | b=***"


def test_cleared_cookies_are_ignored() -> None:
    assert check(["sid=; Max-Age=0", "token=deleted; Max-Age=0", "auth="]) == {}


def test_cookies_set_on_redirects_count() -> None:
    hop = RedirectHop(
        url="https://site.test/login",
        status=302,
        location="https://site.test/home",
        followed=True,
        set_cookies=["sessionid=xyz; Path=/"],
    )
    page = Fetch(requested_url=hop.url, chain=[hop], response=response([]))
    obs = Observation(target=hop.url, page=page, requests_made=2)
    assert "WG-COOKIE-NO-HTTPONLY" in {f.id for f in cookies.check(obs)}


@pytest.mark.parametrize(
    ("header", "name", "attrs"),
    [
        ("a=1; Secure; HttpOnly", "a", {"secure": "", "httponly": ""}),
        (" b = 2 ;SameSite=Strict; PATH=/x ", "b", {"samesite": "Strict", "path": "/x"}),
        ('c="quoted"; Domain=.site.test', "c", {"domain": ".site.test"}),
    ],
)
def test_parse_set_cookie(header: str, name: str, attrs: dict[str, str]) -> None:
    cookie = cookies.parse_set_cookie(header, "https://site.test/")
    assert cookie is not None
    assert cookie.name == name
    assert cookie.attrs == attrs


@pytest.mark.parametrize("header", ["novalue", "=nameless", ""])
def test_parse_set_cookie_rejects(header: str) -> None:
    assert cookies.parse_set_cookie(header, "https://site.test/") is None


@pytest.mark.parametrize(
    ("name", "session_like"),
    [
        ("PHPSESSID", True),
        ("JSESSIONID", True),
        ("connect.sid", True),
        ("sid", True),
        ("auth_token", True),
        ("remember_me", True),
        ("csrftoken", False),
        ("XSRF-TOKEN", False),
        ("theme", False),
        ("consid", False),
    ],
)
def test_session_like(name: str, session_like: bool) -> None:
    cookie = cookies.parse_set_cookie(f"{name}=1", "https://site.test/")
    assert cookie is not None
    assert cookie.session_like is session_like
