"""Command-line interface."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.padding import Padding
from rich.progress import BarColumn, DownloadColumn, Progress, TimeRemainingColumn
from rich.table import Table
from rich.text import Text

from packetscope import __version__, analysis, report, summary
from packetscope.models import (
    Applications,
    DnsDomain,
    DnsHost,
    Finding,
    FlowSummary,
    ProtocolShare,
    Severity,
    Talker,
    TldUse,
)
from packetscope.reader import CaptureError, CaptureStats, ProgressCallback
from packetscope.reporters import csv_report, html, json_report, write_text
from packetscope.rules import config as rules_config
from packetscope.rules import docs as rules_docs
from packetscope.rules import engine

# Exit codes (docs/design.md, "Error handling and exit codes").
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_UNREADABLE = 3

PIPE_WIDTH = 120

app = typer.Typer(
    name="packetscope",
    help=(
        "PCAP analyzer: who talked to whom over which protocols, and what looks "
        "suspicious. Reads capture files only; it never sends traffic."
    ),
    no_args_is_help=True,
    add_completion=False,
)


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"packetscope {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            callback=_version_callback,
            is_eager=True,
            help="Show the version and exit.",
        ),
    ] = None,
) -> None:
    """PacketScope summarizes a capture and flags suspicious traffic, with reasons."""


@app.command()
def analyze(
    capture: Annotated[Path, typer.Argument(help="A pcap or pcapng file.")],
    top: Annotated[
        int, typer.Option("--top", "-n", min=1, max=1000, help="Rows in the top-N tables.")
    ] = 10,
    rules: Annotated[
        Path | None,
        typer.Option("--rules", "-r", help="YAML rules file (see `packetscope rules --yaml`)."),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            help="Exit with code 1 if any finding is at this severity or above.",
            case_sensitive=False,
        ),
    ] = None,
    json_out: Annotated[
        str | None,
        typer.Option(
            "--json", metavar="FILE", help="Write the JSON report here ('-' for stdout only)."
        ),
    ] = None,
    html_out: Annotated[
        Path | None, typer.Option("--html", metavar="FILE", help="Write the HTML report here.")
    ] = None,
    csv_out: Annotated[
        Path | None,
        typer.Option("--csv", metavar="DIR", help="Write flows.csv and findings.csv here."),
    ] = None,
) -> None:
    """Read a capture, summarize it and report suspicious patterns. Never sends traffic."""
    if not capture.is_file():
        _fail(f"{capture}: no such file", EXIT_USAGE)
    try:
        config = rules_config.load(rules)
    except rules_config.ConfigError as err:
        _fail(str(err), EXIT_USAGE)
    rare = None if config.rare_tlds is None else frozenset(config.rare_tlds)
    try:
        with _progress(Console(stderr=True)) as progress:
            result = analysis.run(capture, progress, rare)
    except CaptureError as err:
        _fail(str(err), EXIT_UNREADABLE)
    findings = engine.run(result, config)
    full = report.build(result, capture, findings, config, top)
    written: list[Path] = []
    try:
        if json_out is not None and json_out != "-":
            written.append(Path(json_out))
            write_text(json_report.render(full), written[-1])
        if html_out is not None:
            written.append(html_out)
            write_text(html.render(full), html_out)
        if csv_out is not None:
            written += csv_report.write(full, result.flows, csv_out)
    except OSError as err:
        _fail(f"cannot write report: {err.strerror or err}", EXIT_USAGE)
    if json_out == "-":
        sys.stdout.write(json_report.render(full))
    else:
        _print_terminal(result, findings, top)
    for path in written:
        Console(stderr=True).print(f"Wrote {path}", highlight=False, soft_wrap=True)
    if fail_on is not None and engine.at_or_above(findings, fail_on):
        raise typer.Exit(EXIT_FINDINGS)


def _print_terminal(result: analysis.Analysis, findings: list[Finding], top: int) -> None:
    console = _output_console()
    _print_overview(console, result.stats)
    _print_protocols(console, summary.protocol_mix(result.packets))
    _print_applications(console, summary.applications(result.events))
    _print_states(console, summary.connection_states(result.flows))
    _print_talkers(console, summary.top_talkers(result.packets, top))
    _print_flows(console, summary.top_flows(result.flows, top))
    _print_dns_hosts(console, summary.dns_hosts(result.dns, top))
    _print_dns_domains(console, summary.dns_domains(result.dns, top))
    _print_rare_tlds(console, summary.rare_tlds(result.dns))
    _print_findings(console, findings)


@app.command("rules")
def list_rules(
    rules: Annotated[
        Path | None, typer.Option("--rules", "-r", help="Show the settings from this file.")
    ] = None,
    as_yaml: Annotated[
        bool, typer.Option("--yaml", help="Print the settings as a rules file to edit.")
    ] = False,
    as_markdown: Annotated[
        bool, typer.Option("--markdown", help="Print the rules reference (docs/detections.md).")
    ] = False,
) -> None:
    """List the detection rules and their settings."""
    try:
        config = rules_config.load(rules)
    except rules_config.ConfigError as err:
        _fail(str(err), EXIT_USAGE)
    if as_yaml:
        sys.stdout.write(rules_config.to_yaml(config))
        return
    if as_markdown:
        sys.stdout.write(rules_docs.render(config))
        return
    console = _output_console()
    table = Table(title="Detection rules", title_justify="left")
    table.add_column("Rule", no_wrap=True)
    table.add_column("Severity")
    table.add_column("On")
    table.add_column("Detects", overflow="fold")
    table.add_column("Settings", overflow="fold")
    table.add_column("Reference", no_wrap=True)
    for rule in engine.RULES:
        settings = engine.settings(config, rule)
        values = settings.model_dump(mode="json", exclude={"enabled", "severity"})
        table.add_row(
            f"{rule.id}\n[dim]{rule.key}[/]",
            settings.severity.value,
            "yes" if settings.enabled else "[dim]no[/]",
            rule.detects,
            _plain(", ".join(f"{k}={_setting(v)}" for k, v in values.items())),
            "\n".join(r.id for r in rule.references),
        )
    console.print(table)


def _setting(value: object) -> str:
    if isinstance(value, list):
        return "[" + ", ".join(str(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + "; ".join(f"{k}: {_setting(v)}" for k, v in value.items()) + "}"
    return str(value)


SEVERITY_STYLES = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "yellow",
    Severity.LOW: "cyan",
    Severity.INFO: "dim",
}


def _print_findings(console: Console, findings: list[Finding]) -> None:
    if not findings:
        console.print("\n[green]No findings.[/] No rule's thresholds were reached.")
        return
    counts = {s: sum(f.severity is s for f in findings) for s in Severity}
    tally = ", ".join(f"{n} {s.value}" for s, n in counts.items() if n)
    console.print(f"\n[bold]Findings[/] ({tally})")
    for finding in findings:
        style = SEVERITY_STYLES[finding.severity]
        head = Text()
        head.append(f"{finding.severity.value.upper():<8}", style=style)
        head.append(f" {finding.rule_id}  ", style="bold")
        head.append(finding.title)
        console.print(head)
        console.print(Padding(Text(finding.explanation), (0, 0, 0, 2), expand=False))
        refs = ", ".join(
            r.id if r.id.startswith(r.framework) else f"{r.framework} {r.id}"
            for r in finding.references
        )
        if refs:
            console.print(Padding(Text(refs, style="dim"), (0, 0, 0, 2), expand=False))


def _output_console() -> Console:
    """stdout. A terminal sets its own width; files and pipes get 120 columns, not 80."""
    console = Console()
    if not console.is_terminal:
        console = Console(width=PIPE_WIDTH)
    return console


def _fail(message: str, code: int) -> NoReturn:
    typer.echo(f"packetscope: {message}", err=True)
    raise typer.Exit(code)


@contextmanager
def _progress(console: Console) -> Iterator[ProgressCallback | None]:
    """A byte-based progress bar on an interactive terminal; nothing otherwise (CI, pipes)."""
    if not (console.is_terminal and sys.stderr.isatty()):
        yield None
        return
    bar = Progress(
        "[progress.description]{task.description}",
        BarColumn(),
        DownloadColumn(),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    )
    with bar:
        task = bar.add_task("Reading", total=None)

        def update(done: int, total: int) -> None:
            bar.update(task, completed=done, total=total)

        yield update


def _print_overview(console: Console, stats: CaptureStats) -> None:
    table = Table(title="Capture", show_header=False, title_justify="left")
    table.add_column(style="bold")
    table.add_column()
    table.add_row("File", f"{stats.path} ({stats.format}, {stats.size_bytes:,} bytes)")
    table.add_row("Link type", ", ".join(stats.link_types) or "-")
    table.add_row("Packets", f"{stats.packets:,}")
    table.add_row("Bytes on the wire", f"{stats.wire_bytes:,}")
    if stats.first_ts and stats.last_ts:
        table.add_row(
            "Time span",
            f"{stats.first_ts:%Y-%m-%d %H:%M:%S} to {stats.last_ts:%Y-%m-%d %H:%M:%S} UTC "
            f"({stats.duration_s:,.1f} s)",
        )
    table.add_row("Malformed packets", f"{stats.malformed:,}")
    for reason, count in list(stats.malformed_reasons.items())[:5]:
        table.add_row("", f"{count:,} x {reason}")
    console.print(table)
    if stats.truncated:
        console.print(
            "[yellow]The file ends in the middle of a packet; "
            "everything before that point was read.[/yellow]"
        )


def _print_protocols(console: Console, shares: list[ProtocolShare]) -> None:
    if not shares:
        return
    table = Table(title="Protocols", title_justify="left")
    table.add_column("Protocol")
    table.add_column("Packets", justify="right")
    table.add_column("Bytes", justify="right")
    table.add_column("Share of bytes", justify="right")
    for share in shares:
        table.add_row(
            share.protocol, f"{share.packets:,}", f"{share.bytes:,}", f"{share.byte_share:.1%}"
        )
    console.print(table)


def _print_talkers(console: Console, talkers: list[Talker]) -> None:
    if not talkers:
        return
    table = Table(title="Top talkers (by bytes)", title_justify="left")
    table.add_column("Address", overflow="fold")
    table.add_column("Sent", justify="right")
    table.add_column("Received", justify="right")
    table.add_column("Packets out/in", justify="right")
    table.add_column("Peers", justify="right")
    for t in talkers:
        table.add_row(
            t.address,
            f"{t.bytes_sent:,}",
            f"{t.bytes_received:,}",
            f"{t.packets_sent:,} / {t.packets_received:,}",
            f"{t.peers:,}",
        )
    console.print(table)


def _plain(value: str | None) -> Text:
    """Text from a capture, shown literally: Rich would otherwise read [..] as markup."""
    return Text(value if value is not None else "-")


def _endpoint(address: str, port: int | None) -> str:
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


def _print_applications(console: Console, apps: Applications) -> None:
    rows = [
        ("DNS queries", apps.dns_queries, ""),
        ("DNS responses", apps.dns_responses, f"{apps.dns_nxdomain:,} NXDOMAIN"),
        ("DNS undecodable", apps.dns_undecodable, "port 53/5353 payloads that are not DNS"),
        ("HTTP requests", apps.http_requests, ""),
        ("TLS ClientHellos", apps.tls_client_hellos, f"{apps.tls_with_sni:,} with a server name"),
        ("FTP commands", apps.ftp_commands, ""),
    ]
    rows = [row for row in rows if row[1]]
    if not rows:
        return
    table = Table(title="Applications (seen in payloads)", title_justify="left")
    table.add_column("What")
    table.add_column("Count", justify="right")
    table.add_column("Detail")
    for what, count, detail in rows:
        table.add_row(what, f"{count:,}", detail)
    console.print(table)


def _print_states(console: Console, states: dict[str, int]) -> None:
    if not states:
        return
    line = ", ".join(f"{count:,} {state}" for state, count in states.items())
    console.print(Text(f"TCP connections: {line}"))


def _print_flows(console: Console, flows: list[FlowSummary]) -> None:
    if not flows:
        return
    table = Table(title="Top flows (by bytes)", title_justify="left")
    # Addresses and names wrap rather than being cut short with an ellipsis.
    table.add_column("Client", overflow="fold", min_width=15)
    table.add_column("Server", overflow="fold", min_width=15)
    table.add_column("App")  # from the payload, else the port's usual service, else protocol
    table.add_column("State")
    table.add_column("Packets", justify="right")
    table.add_column("Bytes", justify="right")
    table.add_column("Name", overflow="fold", min_width=12)
    for f in flows:
        table.add_row(
            _plain(_endpoint(f.client, f.client_port)),
            _plain(_endpoint(f.server, f.server_port)),
            _plain(f.app or (f"{f.service}?" if f.service else f.proto)),
            _plain(f.state),
            f"{f.packets:,}",
            f"{f.bytes:,}",
            _plain(f.name),
        )
    console.print(table)


def _print_dns_hosts(console: Console, hosts: list[DnsHost]) -> None:
    if not hosts:
        return
    table = Table(title="DNS clients (most queries first)", title_justify="left")
    table.add_column("Client", overflow="fold")
    table.add_column("Queries", justify="right")
    table.add_column("Peak / min", justify="right")
    table.add_column("NXDOMAIN", justify="right")
    table.add_column("Unique names", justify="right")
    table.add_column("Longest label", justify="right")
    for h in hosts:
        rate = f" ({h.nxdomain_rate:.0%})" if h.nxdomain_rate is not None else ""
        table.add_row(
            h.client,
            f"{h.queries:,}",
            f"{h.peak_per_minute:,}",
            f"{h.nxdomain:,} of {h.answered:,}{rate}",
            f"{h.unique_names:,}",
            str(h.max_label_len),
        )
    console.print(table)


def _print_dns_domains(console: Console, domains: list[DnsDomain]) -> None:
    if not domains:
        return
    table = Table(title="DNS domains (most distinct names first)", title_justify="left")
    table.add_column("Domain", overflow="fold", min_width=16)
    table.add_column("Queries", justify="right")
    table.add_column("Distinct names", justify="right")
    table.add_column("Clients", justify="right")
    table.add_column("NXDOMAIN", justify="right")
    table.add_column("Longest label", justify="right")
    table.add_column("Entropy", justify="right")  # bits/char of long first labels
    table.add_column("Type")
    for d in domains:
        name = _plain(d.parent)
        if d.reverse:
            name.append(" (reverse lookups)", style="dim")
        table.add_row(
            name,
            f"{d.queries:,}",
            f"{d.unique_subdomains:,}",
            f"{d.clients:,}",
            f"{d.nxdomain:,}",
            str(d.max_label_len),
            f"{d.mean_entropy:.2f}" if d.mean_entropy is not None else "-",
            _plain(d.top_qtype),
        )
    console.print(table)


def _print_rare_tlds(console: Console, tlds: list[TldUse]) -> None:
    if not tlds:
        return
    seen = ", ".join(f".{t.tld} ({t.queries:,} queries, {t.names:,} names)" for t in tlds)
    console.print(Text(f"TLDs on the rare-TLD list: {seen}"))
