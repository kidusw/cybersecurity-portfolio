"""Exposed source-control metadata and environment files.

WebGuard sends exactly one GET to ``/.git/HEAD`` and one to ``/.env``. Many
sites answer every path with 200 and an HTML page (soft 404), so a finding
needs the *content* to match, the response to come from the probed path
itself (not a redirect target), and the body to differ from the
random-missing-page baseline.
"""

from __future__ import annotations

import hashlib
import re

from webguard.checks.catalog import spec
from webguard.models import Fetch, Finding, HTTPResponse, Observation

_GIT_HEAD = re.compile(r"^(ref: refs/[\w./-]+|[0-9a-f]{40}|[0-9a-f]{64})$")
_DOTENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=(.*)$")
_DOTENV_INLINE = re.compile(
    r"\b((?:export\s+)?[A-Za-z_][A-Za-z0-9_.]*\s*=)\s*(\"[^\"]*\"|'[^']*'|\S*)"
)
MIN_DOTENV_LINES = 2
MAX_KEYS_SHOWN = 10


def redact_dotenv(text: str) -> str:
    """Replace every KEY=value with KEY=****, wherever it appears in text."""
    return _DOTENV_INLINE.sub(lambda m: m.group(1) + "****", text)


def dotenv_keys(body: bytes) -> list[str]:
    keys: list[str] = []
    for line in body.decode("utf-8", errors="replace").splitlines():
        if line.lstrip().startswith("#"):
            continue
        match = _DOTENV_LINE.match(line)
        if match and match.group(1) not in keys:
            keys.append(match.group(1))
    return keys


def _digest(resp: HTTPResponse) -> str:
    return hashlib.sha256(resp.body).hexdigest()


def _served_by_path(fetch: Fetch, path: str) -> HTTPResponse | None:
    """The 200 response for exactly this path, or None (error, redirect elsewhere, 404...)."""
    resp = fetch.response
    if resp is None or resp.status != 200 or fetch.chain:
        return None
    if not resp.url.split("?", 1)[0].endswith(path):
        return None
    return resp


def _looks_like_html(resp: HTTPResponse) -> bool:
    content_type = (resp.header("content-type") or "").lower()
    start = resp.body.lstrip()[:15].lower()
    return "html" in content_type or start.startswith((b"<!doctype", b"<html", b"<"))


def _same_as_missing_page(resp: HTTPResponse, obs: Observation) -> bool:
    missing = obs.missing_page.response if obs.missing_page else None
    return missing is not None and missing.status == 200 and _digest(missing) == _digest(resp)


def check(obs: Observation) -> list[Finding]:
    findings: list[Finding] = []

    git = obs.probes.get("/.git/HEAD")
    resp = _served_by_path(git, "/.git/HEAD") if git else None
    if resp is not None and not _same_as_missing_page(resp, obs):
        head = resp.body.decode("utf-8", errors="replace").strip()
        if _GIT_HEAD.match(head):
            findings.append(
                spec("WG-GIT-EXPOSED").finding(resp.url, f"GET /.git/HEAD returned: {head[:80]}")
            )

    env = obs.probes.get("/.env")
    resp = _served_by_path(env, "/.env") if env else None
    if resp is not None and not _looks_like_html(resp) and not _same_as_missing_page(resp, obs):
        keys = dotenv_keys(resp.body)
        if len(keys) >= MIN_DOTENV_LINES:
            shown = ", ".join(f"{k}=****" for k in keys[:MAX_KEYS_SHOWN])
            more = f" and {len(keys) - MAX_KEYS_SHOWN} more" if len(keys) > MAX_KEYS_SHOWN else ""
            findings.append(
                spec("WG-ENV-EXPOSED").finding(
                    resp.url,
                    f"GET /.env returned {len(keys)} settings (values masked): {shown}{more}",
                )
            )
    return findings
