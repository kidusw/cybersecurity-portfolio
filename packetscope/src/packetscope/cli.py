"""Command-line interface."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console
from rich.progress import BarColumn, DownloadColumn, Progress, TimeRemainingColumn
from rich.table import Table
from rich.text import Text

from packetscope import __version__, analysis, summary
from packetscope.models import (
    Applications,
    DnsDomain,
    DnsHost,
    FlowSummary,
    ProtocolShare,
    Talker,
    TldUse,
)
from packetscope.reader import CaptureError, CaptureStats, ProgressCallback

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
) -> None:
    """Read a capture and summarize it. Never sends traffic."""
    if not capture.is_file():
        _fail(f"{capture}: no such file", EXIT_USAGE)
    try:
        with _progress(Console(stderr=True)) as progress:
            result = analysis.run(capture, progress)
    except CaptureError as err:
        _fail(str(err), EXIT_UNREADABLE)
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
