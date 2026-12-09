"""Command-line interface."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer

from packetscope import __version__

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
    """Analyze a capture file (arrives in milestone 1)."""
    typer.echo(f"packetscope: analyze is not implemented yet ({capture})", err=True)
    raise typer.Exit(EXIT_USAGE)
