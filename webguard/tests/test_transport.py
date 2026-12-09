from tests.helpers import response
from webguard.checks import transport
from webguard.models import Fetch, Observation, RedirectHop, TLSInfo


def fetch(url: str, *, status: int = 200, redirect_to: str | None = None) -> Fetch:
    chain = []
    if redirect_to:
        chain.append(RedirectHop(url=url, status=301, location=redirect_to, followed=False))
    return Fetch(requested_url=url, chain=chain, response=response([], url=url, status=status))


def obs(target: str, page: Fetch, **kw: object) -> Observation:
    return Observation.model_validate({"target": target, "page": page, "requests_made": 1, **kw})


GOOD_TLS = TLSInfo(host="site.test", port=443, version="TLSv1.3")


def ids(o: Observation) -> list[str]:
    return [f.id for f in transport.check(o)]


def test_https_target_with_redirecting_http() -> None:
    twin = fetch("http://site.test/", status=301, redirect_to="https://site.test/")
    assert ids(obs("https://site.test/", fetch("https://site.test/"), http_twin=twin)) == []


def test_https_target_http_not_served() -> None:
    twin = Fetch(requested_url="http://site.test/", error="ConnectError: refused")
    assert ids(obs("https://site.test/", fetch("https://site.test/"), http_twin=twin)) == []


def test_https_target_http_serves_content() -> None:
    twin = fetch("http://site.test/")
    o = obs("https://site.test/", fetch("https://site.test/"), http_twin=twin)
    (finding,) = transport.check(o)
    assert finding.id == "WG-NO-HTTPS-REDIRECT"
    assert "answered 200 over plain HTTP" in finding.evidence


def test_https_redirect_to_out_of_scope_https_host_counts() -> None:
    twin = fetch("http://site.test/", status=301, redirect_to="https://www.elsewhere.test/")
    assert ids(obs("https://site.test/", fetch("https://site.test/"), http_twin=twin)) == []


def test_http_target_redirected_to_https() -> None:
    page = fetch("http://site.test/", status=301, redirect_to="https://site.test/")
    assert ids(obs("http://site.test/", page, tls=GOOD_TLS)) == []


def test_http_target_without_https() -> None:
    tls = TLSInfo(host="site.test", port=443, error="ConnectionRefusedError: refused")
    (finding,) = transport.check(obs("http://site.test/", fetch("http://site.test/"), tls=tls))
    assert finding.id == "WG-NO-HTTPS"
    assert "https://site.test:443" in finding.evidence


def test_http_target_with_https_available_but_no_redirect() -> None:
    assert ids(obs("http://site.test/", fetch("http://site.test/"), tls=GOOD_TLS)) == [
        "WG-NO-HTTPS-REDIRECT"
    ]


def test_unreachable_page_no_findings() -> None:
    page = Fetch(requested_url="http://site.test/", error="ConnectError")
    assert ids(obs("http://site.test/", page)) == []
