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

from packetscope import __version__, reader
from packetscope.reader import CaptureError, CaptureStats, ProgressCallback

# Exit codes (docs/design.md, "Error handling and exit codes").
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_UNREADABLE = 3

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
) -> None:
    """Read a capture and summarize it. Never sends traffic."""
    if not capture.is_file():
        _fail(f"{capture}: no such file", EXIT_USAGE)
    try:
        with _progress(Console(stderr=True)) as progress:
            stats = reader.scan(capture, progress)
    except CaptureError as err:
        _fail(str(err), EXIT_UNREADABLE)
    _print_overview(Console(), stats)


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
    console.print(table)
    if stats.truncated:
        console.print(
            "[yellow]The file ends in the middle of a packet; "
            "everything before that point was read.[/yellow]"
        )
