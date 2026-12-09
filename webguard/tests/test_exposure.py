import pytest

from tests.helpers import response
from webguard.checks import exposure
from webguard.models import Fetch, Observation, RedirectHop

BASE = "https://site.test"
ENV_BODY = b"APP_KEY=base64:abc123\nDB_PASSWORD='hunter2'\n# comment\nexport API_TOKEN=xyz\n"
SPA_SHELL = b"<!doctype html><html><body><div id=app></div></body></html>"


def fetch(path: str, body: bytes, *, status: int = 200, ctype: str = "text/plain") -> Fetch:
    url = BASE + path
    return Fetch(
        requested_url=url,
        response=response([("Content-Type", ctype)], url=url, status=status, body=body),
    )


def obs(probes: dict[str, Fetch], missing: Fetch | None = None) -> Observation:
    page = fetch("/", b"<html></html>", ctype="text/html")
    return Observation(
        target=BASE + "/",
        page=page,
        probes=probes,
        missing_page=missing or fetch("/webguard-x", b"not found", status=404),
        requests_made=4,
    )


def ids(o: Observation) -> list[str]:
    return [f.id for f in exposure.check(o)]


@pytest.mark.parametrize(
    "head",
    [
        b"ref: refs/heads/main\n",
        b"ref: refs/heads/feature/x-1\n",
        b"3b18e512dba79e4c8300dd08aeb37f8e728b8dad\n",
    ],
)
def test_git_exposed(head: bytes) -> None:
    (finding,) = exposure.check(obs({"/.git/HEAD": fetch("/.git/HEAD", head)}))
    assert finding.id == "WG-GIT-EXPOSED"
    assert finding.evidence.startswith("GET /.git/HEAD returned: ")


@pytest.mark.parametrize(
    ("probe", "missing"),
    [
        (fetch("/.git/HEAD", b"Not Found", status=404), None),
        (fetch("/.git/HEAD", SPA_SHELL, ctype="text/html"), None),  # soft 404
        (fetch("/.git/HEAD", b"ref: something odd"), None),
        # identical to the missing page: the server answers everything the same way
        (
            fetch("/.git/HEAD", b"ref: refs/heads/main"),
            fetch("/webguard-x", b"ref: refs/heads/main"),
        ),
    ],
)
def test_git_not_exposed(probe: Fetch, missing: Fetch | None) -> None:
    assert ids(obs({"/.git/HEAD": probe}, missing)) == []


def test_git_redirected_elsewhere_is_not_exposed() -> None:
    probe = fetch("/login", b"ref: refs/heads/main")
    probe.requested_url = BASE + "/.git/HEAD"
    probe.chain = [
        RedirectHop(url=BASE + "/.git/HEAD", status=302, location=BASE + "/login", followed=True)
    ]
    assert ids(obs({"/.git/HEAD": probe})) == []


def test_env_exposed_masks_every_value() -> None:
    (finding,) = exposure.check(obs({"/.env": fetch("/.env", ENV_BODY)}))
    assert finding.id == "WG-ENV-EXPOSED"
    assert finding.evidence == (
        "GET /.env returned 3 settings (values masked): "
        "APP_KEY=****, DB_PASSWORD=****, API_TOKEN=****"
    )
    for secret in ("abc123", "hunter2", "xyz"):
        assert secret not in finding.evidence


@pytest.mark.parametrize(
    "probe",
    [
        fetch("/.env", b"ONLY_ONE=1\n"),
        fetch("/.env", b"<html><body>A=1\nB=2</body></html>", ctype="text/html"),
        fetch("/.env", b"A=1\nB=2\n", status=403),
        fetch("/.env", SPA_SHELL, ctype="text/html"),
    ],
)
def test_env_not_exposed(probe: Fetch) -> None:
    assert ids(obs({"/.env": probe})) == []


def test_env_key_list_is_capped() -> None:
    body = "".join(f"KEY_{i}=v{i}\n" for i in range(15)).encode()
    (finding,) = exposure.check(obs({"/.env": fetch("/.env", body)}))
    assert finding.evidence.endswith("KEY_9=**** and 5 more")


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("APP_KEY=abc DB_PASSWORD='p w' X=\"q r\"", "APP_KEY=**** DB_PASSWORD=**** X=****"),
        ("export TOKEN=abc", "export TOKEN=****"),
        ("no settings here", "no settings here"),
    ],
)
def test_redact_dotenv(text: str, expected: str) -> None:
    assert exposure.redact_dotenv(text) == expected
