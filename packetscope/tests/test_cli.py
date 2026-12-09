from pathlib import Path

from typer.testing import CliRunner

from packetscope import __version__
from packetscope.cli import EXIT_USAGE, app

runner = CliRunner()


def test_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"packetscope {__version__}"


def test_help_says_it_never_sends_traffic() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "never sends traffic" in result.stdout


def test_analyze_placeholder(tmp_path: Path) -> None:
    result = runner.invoke(app, ["analyze", str(tmp_path / "x.pcap")])
    assert result.exit_code == EXIT_USAGE
