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
    assert obs.requests_made == 3  # page, twin, twin's redirect target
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
