from collections.abc import Iterator

import httpx
import pytest
import respx

from webguard import scanner
from webguard.config import Config
from webguard.fetch import Fetcher
from webguard.models import Observation, TLSInfo
from webguard.scope import Scope
from webguard.tlsprobe import TLSProbe

SCOPE = Scope.parse({"allow": ["site.test", "www.site.test"]})


class RecordingProbe(TLSProbe):
    def __init__(self) -> None:
        super().__init__(1.0)
        self.targets: list[tuple[str, int]] = []

    def inspect(self, host: str, port: int) -> TLSInfo:
        self.targets.append((host, port))
        self.handshakes += 4
        return TLSInfo(host=host, port=port, version="TLSv1.3", verified=True)


def no_dns(host: str) -> list[str]:
    return []


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        # The fixed probes (missing page, /.git/HEAD, /.env) find nothing unless a test says so.
        router.get(url__regex=r"/(webguard-[0-9a-f]{32}|\.git/HEAD|\.env)$", name="probes").respond(
            404
        )
        yield router


def run(target: str) -> tuple[Observation, RecordingProbe]:
    probe = RecordingProbe()
    with Fetcher(SCOPE, Config(delay=0), resolve=no_dns) as fetcher:
        obs = scanner.collect(httpx.URL(target), fetcher, SCOPE, no_dns, probe)
    return obs, probe


def redirect(location: str) -> httpx.Response:
    return httpx.Response(301, headers={"Location": location})


def test_https_target(mock: respx.MockRouter) -> None:
    mock.get("https://site.test/").respond(200)
    mock.get("http://site.test/").mock(return_value=redirect("https://site.test/"))
    obs, probe = run("https://site.test/")
    assert obs.http_twin is not None
    assert obs.http_twin.chain[0].location == "https://site.test/"
    assert probe.targets == [("site.test", 443)]
    assert obs.requests_made == 6  # page, twin, twin's redirect target, 3 probes
    assert obs.tls_handshakes == 4


def test_https_target_on_custom_port_skips_twin(mock: respx.MockRouter) -> None:
    mock.get("https://site.test:8443/").respond(200)
    obs, probe = run("https://site.test:8443/")
    assert obs.http_twin is None
    assert obs.http_twin_note is not None
    assert "8443" in obs.http_twin_note
    assert probe.targets == [("site.test", 8443)]


def test_http_target_redirected_to_https_probes_final_host(mock: respx.MockRouter) -> None:
    mock.get("http://site.test/").mock(return_value=redirect("https://www.site.test/"))
    mock.get("https://www.site.test/").respond(200)
    obs, probe = run("http://site.test/")
    assert obs.http_twin is None
    assert probe.targets == [("www.site.test", 443)]


def test_plain_http_target_probes_443(mock: respx.MockRouter) -> None:
    mock.get("http://site.test:3000/").respond(200)
    _, probe = run("http://site.test:3000/")
    assert probe.targets == [("site.test", 443)]


def test_unreachable_target_stops_early(mock: respx.MockRouter) -> None:
    mock.get("https://site.test/").mock(side_effect=httpx.ConnectError("refused"))
    obs, probe = run("https://site.test/")
    assert obs.http_twin is None
    assert obs.tls is None
    assert probe.targets == []
    assert obs.requests_made == 1


def test_probes_run_on_the_final_origin(mock: respx.MockRouter) -> None:
    mock.get("http://site.test/").mock(return_value=redirect("https://www.site.test/app/"))
    mock.get("https://www.site.test/app/").respond(200)
    seen: list[str] = []

    def probes(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.path == "/.env":
            return httpx.Response(200, text="APP_KEY=topsecret\nDB_PASSWORD=hunter2\n")
        return httpx.Response(404)

    mock["probes"].mock(side_effect=probes)
    obs, _ = run("http://site.test/")
    assert "https://www.site.test/.env" in seen
    assert obs.missing_page is not None
    assert obs.missing_page.requested_url.startswith("https://www.site.test/webguard-")
    assert list(obs.probes) == ["/.git/HEAD", "/.env"]
    # The stored excerpt of an exposed .env is redacted before it can reach a report.
    dumped = obs.model_dump_json()
    assert "topsecret" not in dumped
    assert "hunter2" not in dumped
    assert obs.probes["/.env"].response is not None
    assert obs.probes["/.env"].response.body_excerpt == "APP_KEY=**** DB_PASSWORD=****"


def test_missing_page_path_is_random(mock: respx.MockRouter) -> None:
    mock.get("https://site.test/").respond(200)
    mock.get("http://site.test/").mock(return_value=redirect("https://site.test/"))
    first, _ = run("https://site.test/")
    second, _ = run("https://site.test/")
    assert first.missing_page is not None
    assert second.missing_page is not None
    assert first.missing_page.requested_url != second.missing_page.requested_url
