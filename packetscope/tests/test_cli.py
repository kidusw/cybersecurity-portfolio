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


def test_analyze_shows_applications_states_and_flows() -> None:
    result = runner.invoke(app, ["analyze", str(TESTDATA / "mixed.pcap")])
    assert result.exit_code == 0, result.output
    assert "Applications" in result.stdout
    assert "1 NXDOMAIN" in result.stdout
    assert "1 with a server name" in result.stdout
    assert "TCP connections: 2 closed" in result.stdout
    assert "Top flows" in result.stdout
    assert "192.0.2.10:40001" in result.stdout
    assert "[2001:db8::53]:53" in result.stdout
    assert "www.example.test" in result.stdout


def test_capture_text_is_not_rich_markup(tmp_path: Path) -> None:
    from scapy.utils import wrpcap

    from tests import captures

    request = b"GET / HTTP/1.1\r\nHost: [bold red]evil[/bold red] [link=http://x]y\x1b[2J\r\n\r\n"
    pkt = captures.tcp(captures.CLIENT, 40000, captures.WEB, 80, "PA", 0, request)
    path = tmp_path / "x.pcap"
    wrpcap(str(path), [pkt])
    result = runner.invoke(app, ["analyze", str(path)])
    assert result.exit_code == 0, result.output
    assert "[bold red]evil[/bold red]" in result.stdout  # shown literally, not styled
    assert "\x1b" not in result.stdout  # the ESC byte was escaped by extract.clean
    assert "\\x1b[2J" in result.stdout


def test_analyze_shows_dns_tables(tmp_path: Path) -> None:
    from scapy.utils import wrpcap

    from tests import captures

    pkts = [
        *captures.dns_lookups(captures.CLIENT, captures.browsing_names()),
        *captures.dns_lookups("192.0.2.77", captures.tunnel_names(30), start=1, qtype="TXT"),
        *captures.dns_lookups("192.0.2.88", captures.dga_names(12), start=2, rcode=3),
    ]
    path = tmp_path / "x.pcap"
    wrpcap(str(path), sorted(pkts, key=lambda p: float(p.time)))
    result = runner.invoke(app, ["analyze", str(path)])
    assert result.exit_code == 0, result.output
    assert "DNS clients" in result.stdout
    assert "12 of 12 (100%)" in result.stdout
    assert "DNS domains" in result.stdout
    assert "example-c2.test" in result.stdout
    assert "in-addr.arpa (reverse lookups)" in result.stdout
    assert "TLDs on the rare-TLD list: .xyz (12 queries, 12 names)" in result.stdout


RULES_DATA = Path(__file__).resolve().parent.parent / "testdata" / "rules"


def test_analyze_prints_findings() -> None:
    result = runner.invoke(app, ["analyze", str(RULES_DATA / "port_scan_vertical.pcap")])
    assert result.exit_code == 0, result.output
    assert "Findings (1 medium)" in result.stdout
    assert "PS-PORT-SCAN" in result.stdout
    assert "MITRE ATT&CK T1046" in result.stdout


def test_analyze_without_findings_says_so() -> None:
    result = runner.invoke(app, ["analyze", str(RULES_DATA / "busy_client.pcap")])
    assert result.exit_code == 0, result.output
    assert "No findings." in result.stdout


@pytest.mark.parametrize(
    ("threshold", "code"), [("high", 1), ("HIGH", 1), ("low", 1), ("critical", 0)]
)
def test_fail_on(threshold: str, code: int) -> None:
    capture = str(RULES_DATA / "cleartext_logins.pcap")
    result = runner.invoke(app, ["analyze", capture, "--fail-on", threshold])
    assert result.exit_code == code, result.output


def test_fail_on_rejects_unknown_severity() -> None:
    capture = str(RULES_DATA / "cleartext_logins.pcap")
    result = runner.invoke(app, ["analyze", capture, "--fail-on", "urgent"])
    assert result.exit_code == 2


def test_rules_file_changes_the_result(tmp_path: Path) -> None:
    rules = tmp_path / "rules.yaml"
    rules.write_text("port_scan:\n  enabled: false\n", encoding="utf-8")
    capture = str(RULES_DATA / "port_scan_vertical.pcap")
    result = runner.invoke(app, ["analyze", capture, "--rules", str(rules), "--fail-on", "info"])
    assert result.exit_code == 0, result.output
    assert "No findings." in result.stdout


def test_invalid_rules_file_is_a_usage_error(tmp_path: Path) -> None:
    rules = tmp_path / "rules.yaml"
    rules.write_text("port_scan:\n  min_port: 5\n", encoding="utf-8")
    capture = str(RULES_DATA / "port_scan_vertical.pcap")
    for args in (["analyze", capture, "--rules", str(rules)], ["rules", "--rules", str(rules)]):
        result = runner.invoke(app, args)
        assert result.exit_code == 2
        assert "port_scan.min_port" in result.output


def test_rules_lists_every_rule() -> None:
    from packetscope.rules import engine

    result = runner.invoke(app, ["rules"])
    assert result.exit_code == 0, result.output
    for rule in engine.RULES:
        assert rule.id in result.stdout
    assert "min_ports=20" in result.stdout


def test_rules_yaml_is_a_valid_rules_file(tmp_path: Path) -> None:
    from packetscope.rules.config import RulesConfig, load

    result = runner.invoke(app, ["rules", "--yaml"])
    assert result.exit_code == 0, result.output
    path = tmp_path / "rules.yaml"
    path.write_text(result.stdout, encoding="utf-8")
    assert load(path) == RulesConfig()
