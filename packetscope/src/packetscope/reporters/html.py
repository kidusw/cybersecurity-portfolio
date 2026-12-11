"""Single-file HTML report.

Almost every string in it came from the capture (hostnames, HTTP Hosts,
TLS server names, DNS names), so whoever sent the traffic chose it. It is
rendered with Jinja2 autoescape on and StrictUndefined, carries a CSP that
allows no scripts and no outside requests, contains no JavaScript, and
never turns capture text into a link: only references to MITRE ATT&CK and
CWE, which come from PacketScope itself, are links.
"""

from __future__ import annotations

from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined

from packetscope.models import Report, Severity

CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src data:; "
    "base-uri 'none'; form-action 'none'"
)

_env = Environment(
    loader=PackageLoader("packetscope.reporters", "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def _number(value: float | int) -> str:
    return f"{value:,}" if isinstance(value, int) else f"{value:,.1f}"


def _percent(value: float | None) -> str:
    return "-" if value is None else f"{value:.0%}"


def _endpoint(address: str, port: int | None) -> str:
    if port is None:
        return address
    return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"


_env.filters["number"] = _number
_env.filters["percent"] = _percent
_env.globals["endpoint"] = _endpoint


def render(report: Report) -> str:
    data: dict[str, Any] = report.model_dump(mode="json")
    return _env.get_template("report.html.j2").render(
        r=data,
        csp=CSP,
        severities=[s.value for s in Severity],
    )
