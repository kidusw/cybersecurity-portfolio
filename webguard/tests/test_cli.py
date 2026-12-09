import json
import re
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx
from typer.testing import CliRunner

from webguard import __version__, cli
from webguard.cli import app
from webguard.config import Config
from webguard.models import TLSInfo
from webguard.tlsprobe import TLSProbe

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"webguard {__version__}"


@pytest.mark.parametrize("args", [[], ["--help"]])
def test_help_mentions_permission(args: list[str]) -> None:
    result = runner.invoke(app, args)
    assert "written permission" in result.output


# --- scan -----------------------------------------------------------------


class FakeProbe(TLSProbe):
    """A healthy TLS setup, without opening a connection."""

    def inspect(self, host: str, port: int) -> TLSInfo:
        self.handshakes += 4
        now = datetime.now(UTC)
        return TLSInfo(
            host=host,
            port=port,
            version="TLSv1.3",
            cipher="TLS_AES_128_GCM_SHA256",
            sans=[f"DNS:{host}"],
            not_before=now - timedelta(days=10),
            not_after=now + timedelta(days=80),
            key_type="ECDSA secp256r1",
            key_bits=256,
            signature_algorithm="ecdsa-with-SHA256",
            verified=True,
            hostname_match=True,
            legacy_protocols={"TLSv1": "refused", "TLSv1.1": "refused"},
        )


@pytest.fixture
def scope_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(cli, "resolve", lambda host: [])  # no real DNS in tests
    monkeypatch.setattr(cli, "make_probe", lambda config, pace: FakeProbe(1.0, pace=pace))
    path = tmp_path / "scope.yaml"
    path.write_text("name: test\nallow:\n  - site.test\n  - 127.0.0.1\n", encoding="utf-8")
    return path


@pytest.fixture
def mock() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False, assert_all_mocked=True) as router:
        # The fixed probes (missing page, /.git/HEAD, /.env) find nothing unless a test says so.
        router.get(url__regex=r"/(webguard-[0-9a-f]{32}|\.git/HEAD|\.env)$", name="probes").respond(
            404
        )
        # Plain HTTP redirects to HTTPS unless a test says otherwise.
        router.get("http://site.test/").mock(
            return_value=httpx.Response(301, headers={"Location": "https://site.test/"})
        )
        yield router


def test_scan_writes_json_report_to_stdout(mock: respx.MockRouter, scope_file: Path) -> None:
    mock.get("http://site.test/").mock(
        return_value=httpx.Response(301, headers={"Location": "https://site.test/"})
    )
    mock.get("https://site.test/").respond(200, headers={"Server": "nginx"}, text="ok")
    result = runner.invoke(app, ["scan", "http://site.test", "-s", str(scope_file), "--delay", "0"])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report["tool"] == "webguard"
    assert report["target"] == "http://site.test/"
    assert report["scope"] == {"name": "test", "allow": ["site.test", "127.0.0.1"]}
    page = report["observation"]["page"]
    assert page["chain"][0]["location"] == "https://site.test/"
    assert page["response"]["status"] == 200
    assert ["Server", "nginx"] in page["response"]["headers"]
    assert "body" not in page["response"]
    assert report["observation"]["requests_made"] == 5  # page (2 hops) + 3 probes
    assert "301 http://site.test/ -> https://site.test/" in result.stderr


def test_scan_writes_report_file(mock: respx.MockRouter, scope_file: Path, tmp_path: Path) -> None:
    mock.get("https://site.test/").respond(200)
    out = tmp_path / "reports" / "site.json"
    result = runner.invoke(
        app,
        ["scan", "site.test", "-s", str(scope_file), "--delay", "0", "-o", str(out)],
    )
    assert result.exit_code == 0, result.output
    assert result.stdout == ""
    assert json.loads(out.read_text(encoding="utf-8"))["target"] == "https://site.test/"


def test_scan_reports_blocked_redirect(mock: respx.MockRouter, scope_file: Path) -> None:
    mock.get("https://site.test/").mock(
        return_value=httpx.Response(302, headers={"Location": "https://elsewhere.test/"})
    )
    elsewhere = mock.get("https://elsewhere.test/").respond(200)
    result = runner.invoke(app, ["scan", "https://site.test/", "-s", str(scope_file)])
    assert result.exit_code == 0, result.output
    assert not elsewhere.called
    assert "-x https://elsewhere.test/" in result.stderr
    assert "not followed" in result.stderr


@pytest.mark.parametrize(
    ("args", "message"),
    [
        (["https://evil.test/"], "out of scope"),
        (["ftp://site.test/"], "only http and https"),
        (["https://site.test/", "--timeout", "0"], "--timeout"),
        (["https://site.test/", "--user-agent", ""], "--user-agent"),
    ],
)
def test_scan_usage_errors_send_nothing(
    mock: respx.MockRouter, scope_file: Path, args: list[str], message: str
) -> None:
    result = runner.invoke(app, ["scan", *args, "-s", str(scope_file)])
    assert result.exit_code == cli.EXIT_USAGE
    assert message in result.stderr
    assert not mock.calls


def test_scan_without_scope_file(mock: respx.MockRouter, tmp_path: Path) -> None:
    result = runner.invoke(
        app, ["scan", "https://site.test/", "-s", str(tmp_path / "missing.yaml")]
    )
    assert result.exit_code == cli.EXIT_USAGE
    assert "scope.example.yaml" in result.stderr
    assert not mock.calls


def test_scan_unreachable(mock: respx.MockRouter, scope_file: Path) -> None:
    mock.get("https://site.test/").mock(side_effect=httpx.ConnectError("refused"))
    result = runner.invoke(app, ["scan", "https://site.test/", "-s", str(scope_file)])
    assert result.exit_code == cli.EXIT_UNREACHABLE
    assert "unreachable: ConnectError: refused" in result.stderr
    assert "Is it running?" in result.stderr
    assert result.stdout == ""


def test_scan_server_not_ready_hint(mock: respx.MockRouter, scope_file: Path) -> None:
    mock.get("https://site.test/").mock(
        side_effect=httpx.RemoteProtocolError("Server disconnected without sending a response.")
    )
    result = runner.invoke(app, ["scan", "https://site.test/", "-s", str(scope_file)])
    assert result.exit_code == cli.EXIT_UNREACHABLE
    assert "wait until it is ready" in result.stderr


def test_scan_reports_header_findings(mock: respx.MockRouter, scope_file: Path) -> None:
    mock.get("https://site.test/").respond(200, headers={"Content-Type": "text/html"})
    result = runner.invoke(app, ["scan", "https://site.test/", "-s", str(scope_file)])
    assert result.exit_code == 0, result.output
    found = [f["id"] for f in json.loads(result.stdout)["findings"]]
    assert found[0] == "WG-CSP-MISSING"  # high severity first
    assert "WG-HSTS-MISSING" in found
    assert "Findings (6):" in result.stderr
    assert "HIGH" in result.stderr


def test_scan_clean_site(mock: respx.MockRouter, scope_file: Path) -> None:
    mock.get("https://site.test/").respond(
        200,
        headers=[
            ("Strict-Transport-Security", "max-age=31536000; includeSubDomains"),
            (
                "Content-Security-Policy",
                "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
            ),
            ("X-Content-Type-Options", "nosniff"),
            ("Referrer-Policy", "no-referrer"),
            ("Permissions-Policy", "camera=()"),
        ],
    )
    result = runner.invoke(app, ["scan", "https://site.test/", "-s", str(scope_file)])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)["findings"] == []
    assert "No findings." in result.stderr


def test_scan_reports_score_and_fixes(mock: respx.MockRouter, scope_file: Path) -> None:
    mock.get("https://site.test/").respond(200, headers={"Server": "nginx/1.27.5"})
    result = runner.invoke(app, ["scan", "https://site.test/", "-s", str(scope_file)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    score = report["score"]
    assert 0 <= score["score"] < 100
    assert score["grade"] in "ABCDF"
    assert f"Score: {score['score']}/100, grade {score['grade']}" in result.stderr
    server = next(f for f in report["findings"] if f["id"] == "WG-SERVER-VERSION")
    assert server["fixes"]["nginx"].endswith("server_tokens off;")
    assert "ServerTokens Prod" in server["fixes"]["apache"]


@pytest.mark.parametrize(
    ("fail_on", "code"),
    [("high", 1), ("HIGH", 1), ("medium", 1), ("critical", 0)],
)
def test_fail_on(mock: respx.MockRouter, scope_file: Path, fail_on: str, code: int) -> None:
    mock.get("https://site.test/").respond(200)  # no CSP: a high finding, nothing critical
    result = runner.invoke(
        app, ["scan", "https://site.test/", "-s", str(scope_file), "--fail-on", fail_on]
    )
    assert result.exit_code == code, result.output
    assert ("failing (--fail-on)" in result.stderr) == (code == 1)
    assert json.loads(result.stdout)["findings"]  # the report is still written


def test_fail_on_rejects_unknown_severity(mock: respx.MockRouter, scope_file: Path) -> None:
    result = runner.invoke(
        app, ["scan", "https://site.test/", "-s", str(scope_file), "--fail-on", "severe"]
    )
    assert result.exit_code == 2
    assert not mock.calls


def test_findings_command_prints_catalogue() -> None:
    result = runner.invoke(app, ["findings"])
    assert result.exit_code == 0
    assert result.stdout.startswith("# WebGuard finding catalogue")


def test_findings_command_writes_file(tmp_path: Path) -> None:
    out = tmp_path / "findings.md"
    result = runner.invoke(app, ["findings", "-o", str(out)])
    assert result.exit_code == 0
    assert b"\r\n" not in out.read_bytes()
    assert out.read_text(encoding="utf-8").startswith("# WebGuard finding catalogue")


def test_scan_html_format(mock: respx.MockRouter, scope_file: Path, tmp_path: Path) -> None:
    mock.get("https://site.test/").respond(200, headers={"Set-Cookie": "sid=abc123; Path=/"})
    out = tmp_path / "site.html"
    result = runner.invoke(
        app,
        ["scan", "https://site.test/", "-s", str(scope_file), "--format", "html", "-o", str(out)],
    )
    assert result.exit_code == 0, result.output
    page = out.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>")
    assert "abc123" not in page
    assert "sid=***" in page


def test_report_command_turns_json_into_html(
    mock: respx.MockRouter, scope_file: Path, tmp_path: Path
) -> None:
    mock.get("https://site.test/").respond(200)
    saved = tmp_path / "site.json"
    runner.invoke(app, ["scan", "https://site.test/", "-s", str(scope_file), "-o", str(saved)])
    direct = tmp_path / "direct.html"
    runner.invoke(
        app,
        [
            "scan",
            "https://site.test/",
            "-s",
            str(scope_file),
            "--format",
            "html",
            "-o",
            str(direct),
        ],
    )
    result = runner.invoke(app, ["report", str(saved)])
    assert result.exit_code == 0, result.output
    assert result.stdout.startswith("<!DOCTYPE html>")
    # Same page as scanning straight to HTML, apart from the scan's own timestamps.
    strip = re.compile(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d|\d+ ms|webguard-[0-9a-f]{32}")
    assert strip.sub("", result.stdout) == strip.sub("", direct.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("content", "message"),
    [(None, "cannot read"), ("{}", "is not a WebGuard JSON report"), ("nope", "is not a")],
)
def test_report_command_rejects_bad_input(
    tmp_path: Path, content: str | None, message: str
) -> None:
    path = tmp_path / "in.json"
    if content is not None:
        path.write_text(content, encoding="utf-8")
    result = runner.invoke(app, ["report", str(path)])
    assert result.exit_code == 2
    assert message in result.stderr


@pytest.mark.parametrize(
    ("content", "message"),
    [(None, "cannot read --ca-file"), ("not a certificate", "holds no PEM certificate")],
)
def test_bad_ca_file_sends_nothing(
    mock: respx.MockRouter, scope_file: Path, tmp_path: Path, content: str | None, message: str
) -> None:
    ca = tmp_path / "ca.pem"
    if content is not None:
        ca.write_text(content, encoding="ascii")
    result = runner.invoke(
        app, ["scan", "https://site.test/", "-s", str(scope_file), "--ca-file", str(ca)]
    )
    assert result.exit_code == 2
    assert message in result.stderr
    assert not mock.calls


def test_ca_file_reaches_the_tls_probe(
    mock: respx.MockRouter, scope_file: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pem = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
    ca = tmp_path / "ca.pem"
    ca.write_text(pem, encoding="ascii")
    seen: list[str | None] = []

    def make_probe(config: Config, pace: object) -> FakeProbe:
        seen.append(config.ca_data)
        return FakeProbe(1.0, pace=lambda: None)

    monkeypatch.setattr(cli, "make_probe", make_probe)
    mock.get("https://site.test/").respond(200)
    result = runner.invoke(
        app, ["scan", "https://site.test/", "-s", str(scope_file), "--ca-file", str(ca)]
    )
    assert result.exit_code == 0, result.output
    assert seen == [pem]
