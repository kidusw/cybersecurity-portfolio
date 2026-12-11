"""Report writers: JSON, CSV and HTML, all rendered from one `Report`."""

from __future__ import annotations

from pathlib import Path


def write_text(text: str, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
