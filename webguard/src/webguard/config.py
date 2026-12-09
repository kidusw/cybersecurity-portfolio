"""Run settings and target URL validation."""

from __future__ import annotations

from typing import Annotated

import httpx
from pydantic import BaseModel, ConfigDict, Field, field_validator

from webguard import __version__

DEFAULT_USER_AGENT = f"WebGuard/{__version__} (+https://github.com/kidusw/cybersecurity-portfolio)"


class Config(BaseModel):
    """Validated settings for one scan. Defaults are deliberately gentle."""

    model_config = ConfigDict(frozen=True)

    timeout: Annotated[float, Field(gt=0, le=120)] = 10.0
    """Seconds allowed for each request (connect, read, write and pool)."""

    delay: Annotated[float, Field(ge=0, le=60)] = 0.5
    """Minimum seconds between the starts of two requests."""

    user_agent: Annotated[str, Field(min_length=1, max_length=256)] = DEFAULT_USER_AGENT

    ca_data: str | None = None
    """PEM certificates (from --ca-file) trusted in addition to the system store."""

    max_redirects: Annotated[int, Field(ge=0, le=10)] = 10
    max_body_bytes: Annotated[int, Field(gt=0, le=10 * 1024 * 1024)] = 1024 * 1024
    max_requests: Annotated[int, Field(gt=0, le=50)] = 20
    """Hard cap on requests per run, whatever the checks or redirects ask for."""

    @field_validator("user_agent")
    @classmethod
    def _single_line(cls, value: str) -> str:
        if any(ch in value for ch in "\r\n\0"):
            raise ValueError("must be a single line")
        return value


class TargetError(ValueError):
    """The target is not a usable http(s) URL."""


def normalize_target(raw: str) -> httpx.URL:
    """Turn user input into an absolute http(s) URL.

    A bare host such as ``example.test`` or ``example.test:8443/app`` gets
    ``https://`` prepended. Credentials in the URL are refused: WebGuard is
    unauthenticated by design, and they would end up in the report.
    """
    text = raw.strip()
    if not text:
        raise TargetError("target URL is empty")
    if "://" not in text:
        text = "https://" + text
    try:
        url = httpx.URL(text)
    except (httpx.InvalidURL, ValueError) as err:
        raise TargetError(f"{raw!r} is not a valid URL: {err}") from err
    if url.scheme not in ("http", "https"):
        raise TargetError(f"{raw!r}: only http and https URLs can be scanned")
    if not url.host:
        raise TargetError(f"{raw!r} has no host")
    if url.userinfo:
        raise TargetError(f"{raw!r}: remove the user name and password from the URL")
    if url.fragment:
        url = httpx.URL(str(url).split("#", 1)[0])
    if url.path == "/" and not url.query and not str(url).endswith("/"):
        url = httpx.URL(str(url) + "/")  # httpx keeps "https://host" without the slash
    return url
