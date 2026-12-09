from pathlib import Path

import pytest
from typer.testing import CliRunner

from packetscope import __version__
from packetscope.cli import EXIT_UNREADABLE, EXIT_USAGE, app

runner = CliRunner()
TESTDATA = Path(__file__).resolve().parent.parent / "testdata"


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"packetscope {__version__}"


def test_help_says_it_never_sends_traffic() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "never sends traffic" in result.stdout


@pytest.mark.parametrize("name", ["mixed.pcap", "mixed.pcapng"])
def test_analyze_prints_an_overview(name: str) -> None:
    result = runner.invoke(app, ["analyze", str(TESTDATA / name)])
    assert result.exit_code == 0, result.output
    assert "Packets" in result.stdout
    assert "23" in result.stdout
    assert "ethernet" in result.stdout
    assert "Malformed packets" in result.stdout
    assert "ends in the middle" not in result.stdout


def test_analyze_reports_truncation() -> None:
    result = runner.invoke(app, ["analyze", str(TESTDATA / "truncated.pcap")])
    assert result.exit_code == 0
    assert "ends in the middle of a packet" in result.stdout


def test_analyze_missing_file(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analyze", str(tmp_path / "x.pcap")])
    assert result.exit_code == EXIT_USAGE
    assert "no such file" in result.stderr


def test_analyze_not_a_capture(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("hello")
    result = runner.invoke(app, ["analyze", str(path)])
    assert result.exit_code == EXIT_UNREADABLE
    assert "not a pcap or pcapng file" in result.stderr
    assert "Traceback" not in result.output


def test_progress_bar_only_on_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    import io
    import sys

    from rich.console import Console

    from packetscope.cli import _progress

    with _progress(Console(file=io.StringIO())) as update:
        assert update is None  # not a terminal: CI logs and pipes stay clean

    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    out = io.StringIO()
    with _progress(Console(file=out, force_terminal=True, width=80)) as update:
        assert update is not None
        update(512, 1024)
        update(1024, 1024)
    assert "Reading" in out.getvalue()


def test_analyze_shows_protocols_and_top_talkers() -> None:
    result = runner.invoke(app, ["analyze", str(TESTDATA / "mixed.pcap"), "--top", "2"])
    assert result.exit_code == 0, result.output
    assert "Protocols" in result.stdout
    assert "icmp" in result.stdout
    assert "Top talkers" in result.stdout
    assert "192.0.2.10" in result.stdout
    assert "198.51.100.20" in result.stdout
    assert "192.0.2.53 " not in result.stdout  # third by bytes, cut by --top 2


def test_analyze_lists_malformed_reasons() -> None:
    result = runner.invoke(app, ["analyze", str(TESTDATA / "malformed.pcap")])
    assert "1 x ipv4 header cut short" in result.stdout
    assert "malformed" in result.stdout  # as a row in the protocol table
