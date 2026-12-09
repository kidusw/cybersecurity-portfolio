from collections.abc import Iterator

import httpx
import pytest
import respx

from webguard.config import Config
from webguard.fetch import Fetcher, excerpt
from webguard.scope import OutOfScopeError, Scope

SCOPE = Scope.parse({"name": "test", "allow": ["site.test", "www.site.test", "127.0.0.1"]})


def no_dns(host: str) -> list[str]:
    return []


class FakeClock:
    """Monotonic clock that only moves when the fetcher sleeps."""

    def __init__(self) -> None:
        self.now = 100.0
        self.sleeps: list[float] = []

    def __call__(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def clock() -> FakeClock:
    return FakeClock()


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        yield router


def fetcher(clock: FakeClock, **config: object) -> Fetcher:
    settings = Config.model_validate({"delay": 0, **config})
    return Fetcher(SCOPE, settings, resolve=no_dns, sleep=clock.sleep, clock=clock)


def redirect(location: str, status: int = 301) -> httpx.Response:
    return httpx.Response(status, headers={"Location": location})


def test_plain_page(mock: respx.MockRouter, clock: FakeClock) -> None:
    mock.get("https://site.test/").respond(
        200,
        headers=[("Content-Type", "text/html"), ("Set-Cookie", "a=1"), ("Set-Cookie", "b=2")],
        text="<html><title>Hi</title></html>",
    )
    with fetcher(clock) as f:
        page = f.get("https://site.test/")
    assert page.error is None
    assert page.chain == []
    assert page.response is not None
    assert page.response.status == 200
    assert page.response.set_cookies == ["a=1", "b=2"]
    assert page.response.header("content-type") == "text/html"
    assert page.response.body_excerpt == "<html><title>Hi</title></html>"
    assert f.requests_made == 1


def test_sends_honest_user_agent_and_no_credentials(
    mock: respx.MockRouter, clock: FakeClock
) -> None:
    route = mock.get("https://site.test/").respond(200)
    with fetcher(clock, user_agent="WebGuard/test") as f:
        f.get("https://site.test/")
    request = route.calls.last.request
    assert request.headers["user-agent"] == "WebGuard/test"
    assert "authorization" not in request.headers


def test_follows_in_scope_redirect_chain(mock: respx.MockRouter, clock: FakeClock) -> None:
    mock.get("http://site.test/").mock(return_value=redirect("https://site.test/"))
    mock.get("https://site.test/").mock(return_value=redirect("/home", 302))
    mock.get("https://site.test/home").respond(200, text="home")
    with fetcher(clock) as f:
        page = f.get("http://site.test/")
    assert [(h.url, h.status, h.location, h.followed) for h in page.chain] == [
        ("http://site.test/", 301, "https://site.test/", True),
        ("https://site.test/", 302, "https://site.test/home", True),
    ]
    assert page.final_url == "https://site.test/home"
    assert f.requests_made == 3


def test_out_of_scope_redirect_is_recorded_not_followed(
    mock: respx.MockRouter, clock: FakeClock
) -> None:
    mock.get("https://site.test/").mock(return_value=redirect("https://evil.test/phish"))
    evil = mock.get("https://evil.test/phish").respond(200)
    with fetcher(clock) as f:
        page = f.get("https://site.test/")
    assert not evil.called
    (hop,) = page.chain
    assert hop.location == "https://evil.test/phish"
    assert not hop.followed
    assert hop.blocked_reason is not None
    assert hop.blocked_reason.startswith("out of scope")
    # The redirect itself is the last response, so its headers can still be checked.
    assert page.response is not None
    assert page.response.status == 301
    assert f.requests_made == 1


@pytest.mark.parametrize(
    ("location", "reason"),
    [
        ("ftp://site.test/file", "not an http(s) URL"),
        ("javascript:alert(1)", "not an http(s) URL"),
        ("https://site.test/", "redirect loop"),
    ],
)
def test_refused_redirects(
    mock: respx.MockRouter, clock: FakeClock, location: str, reason: str
) -> None:
    mock.get("https://site.test/").mock(return_value=redirect(location))
    with fetcher(clock) as f:
        page = f.get("https://site.test/")
    assert page.chain[-1].blocked_reason is not None
    assert reason in page.chain[-1].blocked_reason
    assert f.requests_made == 1


def test_redirect_limit(mock: respx.MockRouter, clock: FakeClock) -> None:
    for i in range(5):
        mock.get(f"https://site.test/{i}").mock(return_value=redirect(f"/{i + 1}"))
    with fetcher(clock, max_redirects=2) as f:
        page = f.get("https://site.test/0")
    assert [h.followed for h in page.chain] == [True, True, False]
    assert page.chain[-1].blocked_reason == "more than 2 redirects"
    assert f.requests_made == 3


def test_request_budget(mock: respx.MockRouter, clock: FakeClock) -> None:
    for i in range(5):
        mock.get(f"https://site.test/{i}").mock(return_value=redirect(f"/{i + 1}"))
    with fetcher(clock, max_requests=2) as f:
        page = f.get("https://site.test/0")
        assert page.chain[-1].blocked_reason == "request budget exhausted"
        assert f.requests_made == 2
        later = f.get("https://site.test/4")
    assert later.error == "request budget exhausted"
    assert later.response is None


def test_target_out_of_scope_sends_nothing(mock: respx.MockRouter, clock: FakeClock) -> None:
    route = mock.get("https://evil.test/").respond(200)
    with fetcher(clock) as f, pytest.raises(OutOfScopeError):
        f.get("https://evil.test/")
    assert not route.called


def test_network_error_is_recorded(mock: respx.MockRouter, clock: FakeClock) -> None:
    mock.get("https://site.test/").mock(side_effect=httpx.ConnectTimeout("timed out"))
    with fetcher(clock) as f:
        page = f.get("https://site.test/")
    assert page.response is None
    assert page.error == "ConnectTimeout: timed out"


def test_error_mid_chain_keeps_the_chain(mock: respx.MockRouter, clock: FakeClock) -> None:
    mock.get("https://site.test/").mock(return_value=redirect("https://www.site.test/"))
    mock.get("https://www.site.test/").mock(side_effect=httpx.ConnectError("refused"))
    with fetcher(clock) as f:
        page = f.get("https://site.test/")
    assert page.chain[0].followed
    assert page.error == "ConnectError: refused"
    assert page.response is not None  # the redirect that was received
    assert page.response.status == 301


def test_body_is_capped(mock: respx.MockRouter, clock: FakeClock) -> None:
    mock.get("https://site.test/").respond(200, content=b"x" * 5000)
    with fetcher(clock, max_body_bytes=1000) as f:
        page = f.get("https://site.test/")
    assert page.response is not None
    assert page.response.body_bytes == 1000
    assert page.response.truncated
    assert len(page.response.body) == 1000


def test_body_is_not_serialized(mock: respx.MockRouter, clock: FakeClock) -> None:
    mock.get("https://site.test/").respond(200, text="secret-ish body")
    with fetcher(clock) as f:
        page = f.get("https://site.test/")
    assert "body" not in page.model_dump()["response"]


def test_requests_are_paced(mock: respx.MockRouter, clock: FakeClock) -> None:
    mock.get("https://site.test/").mock(return_value=redirect("/a"))
    mock.get("https://site.test/a").mock(return_value=redirect("/b"))
    mock.get("https://site.test/b").respond(200)
    with fetcher(clock, delay=0.5) as f:
        f.get("https://site.test/")
    assert clock.sleeps == [0.5, 0.5]  # none before the first request


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        (b"hello\r\n\tworld", "hello world"),
        (b"\x00\x1b[31mred\x7f", "[31mred"),
        (b"caf\xc3\xa9 \xff", "café �"),
        (b"a" * 1000, "a" * 256),
    ],
)
def test_excerpt(body: bytes, expected: str) -> None:
    assert excerpt(body) == expected
