"""Single-file HTML report.

The page embeds text chosen by the scanned site (headers, body excerpts,
evidence), so it is rendered with Jinja2 autoescape on, carries a CSP that
allows no scripts, contains no JavaScript, and never turns a site-supplied
string into a link: only the reference URLs from WebGuard's own catalogue
are links.

It is rendered from the serialized report (``model_dump(mode="json")``),
the same data the JSON report holds, so masking applied at serialization
(cookie values) and at collection (.env values) carries over, and
``webguard report`` can turn a saved JSON report into the identical page.
"""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any, TextIO

from jinja2 import Environment, PackageLoader, StrictUndefined

from webguard.models import ScanReport, Severity

_env = Environment(
    loader=PackageLoader("webguard.reporters", "templates"),
    autoescape=True,
    undefined=StrictUndefined,
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)

CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"


def render(report: ScanReport) -> str:
    data: dict[str, Any] = report.model_dump(mode="json")
    counts = Counter(f["severity"] for f in data["findings"])
    return _env.get_template("report.html.j2").render(
        r=data,
        csp=CSP,
        severities=[s.value for s in Severity],
        counts={s.value: counts.get(s.value, 0) for s in Severity},
    )


def write(report: ScanReport, out: TextIO | Path) -> None:
    text = render(report)
    if isinstance(out, Path):
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text, encoding="utf-8", newline="\n")
    else:
        out.write(text)
