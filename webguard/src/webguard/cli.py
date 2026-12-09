"""Command-line interface."""

from __future__ import annotations

import sys
from collections.abc import Callable
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from pydantic import ValidationError

from webguard import __version__, scanner, scoring
from webguard.checks import run_all
from webguard.config import DEFAULT_USER_AGENT, Config, TargetError, normalize_target
from webguard.fetch import Fetcher
from webguard.models import Fetch, Finding, Observation, ScanReport, ScopeSummary, Score, Severity
from webguard.reporters import findings_md
from webguard.reporters import html as html_report
from webguard.reporters import json as json_report
from webguard.scope import OutOfScopeError, Resolver, Scope, ScopeError, system_resolve
from webguard.tlsprobe import TLSProbe

# Exit codes (docs/design.md, "Error handling and exit codes").
EXIT_FINDINGS = 1
EXIT_USAGE = 2
EXIT_UNREACHABLE = 3

# Replaced in tests so they never use real DNS.
resolve: Resolver = system_resolve

app = typer.Typer(
    name="webguard",
    help=(
        "Passive web security configuration scanner. "
        "Only scan sites you own or have written permission to test."
    ),
    no_args_is_help=True,
    add_completion=False,
)


class CAFileError(Exception):
    """--ca-file is missing, unreadable or holds no certificate."""


class Format(StrEnum):
    json = "json"
    html = "html"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"webguard {__version__}")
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
    """WebGuard grades a site's headers, cookies, TLS and exposed files."""


def _fail(message: str, code: int) -> typer.Exit:
    typer.echo(f"webguard: {message}", err=True)
    return typer.Exit(code)


@app.command()
def scan(
    url: Annotated[str, typer.Argument(help="Site to scan, e.g. https://localhost:8443/")],
    scope_file: Annotated[
        Path,
        typer.Option("--scope-file", "-s", help="Allow list of hosts, IPs and CIDRs."),
    ] = Path("scope.yaml"),
    timeout: Annotated[float, typer.Option(help="Seconds allowed per request.")] = 10.0,
    delay: Annotated[float, typer.Option(help="Minimum seconds between requests.")] = 0.5,
    user_agent: Annotated[str, typer.Option(help="User-Agent header.")] = DEFAULT_USER_AGENT,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the report here instead of stdout."),
    ] = None,
    fmt: Annotated[Format, typer.Option("--format", help="Report format.")] = Format.json,
    ca_file: Annotated[
        Path | None,
        typer.Option(
            "--ca-file",
            help="PEM file of extra CA certificates to trust (for internal or lab sites).",
        ),
    ] = None,
    fail_on: Annotated[
        Severity | None,
        typer.Option(
            "--fail-on",
            case_sensitive=False,
            help="Exit with code 1 if any finding is at least this severe (for CI).",
        ),
    ] = None,
) -> None:
    """Scan one URL and write a report. Nothing is sent to hosts outside the scope file."""
    try:
        scope = Scope.load(scope_file)
        target = normalize_target(url)
        ca_data = _read_ca_file(ca_file)
        config = Config(timeout=timeout, delay=delay, user_agent=user_agent, ca_data=ca_data)
        scope.check(target.host, resolve)
    except (ScopeError, TargetError, CAFileError) as err:
        raise _fail(str(err), EXIT_USAGE) from None
    except ValidationError as err:
        problems = "; ".join(f"--{e['loc'][0]}: {e['msg']}".replace("_", "-") for e in err.errors())
        raise _fail(problems, EXIT_USAGE) from None
    except OutOfScopeError as err:
        raise _fail(f"{err}; nothing was sent", EXIT_USAGE) from None

    started = datetime.now(UTC)
    with Fetcher(scope, config, resolve=resolve) as fetcher:
        probe = make_probe(config, fetcher.pace)
        observation = scanner.collect(target, fetcher, scope, resolve, probe)
    finished = datetime.now(UTC)

    page = observation.page
    _print_summary(observation)
    if page.response is None:
        raise _fail(
            f"{target} is unreachable: {page.error}{_unreachable_hint(page.error)}",
            EXIT_UNREACHABLE,
        )

    findings = run_all(observation)
    result = scoring.score(findings)
    _print_findings(findings)
    _print_score(result)
    report = ScanReport(
        version=__version__,
        started_at=started,
        finished_at=finished,
        target=str(target),
        scope=ScopeSummary(name=scope.name, allow=list(scope.entries)),
        observation=observation,
        findings=findings,
        score=result,
    )
    _write(report, fmt, output)
    if fail_on is not None:
        failing = [f for f in findings if f.severity.rank <= fail_on.rank]
        if failing:
            typer.echo(
                f"{len(failing)} finding(s) at or above {fail_on.value}: failing (--fail-on)",
                err=True,
            )
            raise typer.Exit(EXIT_FINDINGS)


@app.command()
def findings(
    output: Annotated[
        Path | None,
        typer.Option("-o", "--output", help="Write to this file (UTF-8) instead of stdout."),
    ] = None,
) -> None:
    """Print the catalogue of every finding ID as Markdown (docs/findings.md)."""
    text = findings_md.render()
    if output is None:
        typer.echo(text, nl=False)
    else:
        output.write_text(text, encoding="utf-8", newline="\n")
        typer.echo(f"catalogue written to {output}", err=True)


def make_probe(config: Config, pace: Callable[[], None]) -> TLSProbe:
    """Replaced in tests, which must not open TLS connections to made-up hosts."""
    return TLSProbe(config.timeout, cadata=config.ca_data, pace=pace)


@app.command()
def report(
    json_file: Annotated[Path, typer.Argument(help="A JSON report written by `webguard scan`.")],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the HTML here instead of stdout."),
    ] = None,
) -> None:
    """Turn a saved JSON report into the HTML report. Sends nothing."""
    try:
        saved = ScanReport.model_validate_json(json_file.read_bytes())
    except OSError as err:
        raise _fail(f"cannot read {json_file}: {err.strerror or err}", EXIT_USAGE) from None
    except ValidationError as err:
        raise _fail(
            f"{json_file} is not a WebGuard JSON report ({err.error_count()} problems, first: "
            f"{err.errors()[0]['msg']})",
            EXIT_USAGE,
        ) from None
    _write(saved, Format.html, output)


def _read_ca_file(path: Path | None) -> str | None:
    if path is None:
        return None
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as err:
        raise CAFileError(f"cannot read --ca-file {path}: {err}") from None
    if "-----BEGIN CERTIFICATE-----" not in text:
        raise CAFileError(f"--ca-file {path} holds no PEM certificate")
    return text


def _write(report: ScanReport, fmt: Format, output: Path | None) -> None:
    writer = html_report if fmt is Format.html else json_report
    if output is None:
        reconfigure = getattr(sys.stdout, "reconfigure", None)
        if reconfigure is not None:  # Windows consoles default to a legacy code page
            reconfigure(encoding="utf-8")
        writer.write(report, sys.stdout)
    else:
        writer.write(report, output)
        typer.echo(f"report written to {output}", err=True)


def _print_fetch(fetch: Fetch, label: str = "") -> None:
    for hop in fetch.chain:
        arrow = "->" if hop.followed else "-x"
        note = f"  ({hop.blocked_reason}, not followed)" if hop.blocked_reason else ""
        typer.echo(f"{label}{hop.status} {hop.url} {arrow} {hop.location}{note}", err=True)
    if fetch.response is not None:
        resp = fetch.response
        size = f"{resp.body_bytes} bytes" + (", truncated" if resp.truncated else "")
        typer.echo(f"{label}{resp.status} {resp.url}  ({size}, {resp.elapsed_ms} ms)", err=True)
    if fetch.error:
        typer.echo(f"{label}error: {fetch.error}", err=True)


def _print_summary(obs: Observation) -> None:
    """Human-readable progress on stderr, so stdout stays clean JSON."""
    _print_fetch(obs.page)
    if obs.http_twin is not None:
        _print_fetch(obs.http_twin, label="[http] ")
    elif obs.http_twin_note:
        typer.echo(f"[http] {obs.http_twin_note}", err=True)
    probes = ([obs.missing_page] if obs.missing_page else []) + list(obs.probes.values())
    for probe in probes:
        result = probe.response.status if probe.response else probe.error
        typer.echo(f"[probe] {probe.requested_url} -> {result}", err=True)
    tls = obs.tls
    if tls is not None:
        where = f"{tls.host}:{tls.port}"
        if tls.error:
            typer.echo(f"[tls] {where}: no handshake ({tls.error})", err=True)
        else:
            trust = "trusted" if tls.verified else f"NOT trusted ({tls.verify_error})"
            expires = f", expires {tls.not_after:%Y-%m-%d}" if tls.not_after else ""
            typer.echo(f"[tls] {where}: {tls.version} {tls.cipher}, {trust}{expires}", err=True)


def _print_findings(findings: list[Finding]) -> None:
    if not findings:
        typer.echo("\nNo findings.", err=True)
        return
    typer.echo(f"\nFindings ({len(findings)}):", err=True)
    width = max(len(f.severity) for f in findings)
    for f in findings:
        typer.echo(f"  {f.severity.upper():<{width}}  {f.id:<24} {f.title}", err=True)


def _unreachable_hint(error: str | None) -> str:
    """A next step for the common ways a first request fails."""
    if error is None:
        return ""
    if error.startswith("RemoteProtocolError"):
        return (
            "\n  The port accepted the connection but nothing answered. If the site was just"
            " started (e.g. a Docker container), wait until it is ready and try again; also"
            " check http vs https."
        )
    if error.startswith(("ConnectError", "ConnectTimeout")):
        return "\n  Nothing is listening there, or a firewall drops the connection. Is it running?"
    if error.startswith(("ReadTimeout", "WriteTimeout", "PoolTimeout")):
        return "\n  The server is too slow to answer; try a larger --timeout."
    return ""


def _print_score(result: Score) -> None:
    note = " (capped at F by a critical finding)" if result.capped_by_critical else ""
    typer.echo(f"\nScore: {result.score}/100, grade {result.grade}{note}", err=True)
