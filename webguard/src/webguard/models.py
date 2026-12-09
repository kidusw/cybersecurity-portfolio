"""Data models shared by checks, scoring and reporters.

Findings are what checks produce; Fetch, Observation and ScanReport hold what
the scanner recorded and what goes into the report (see docs/design.md).
"""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    """How much a finding matters. Order is significant: see `rank`."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """0 for critical up to 4 for info, for sorting most severe first."""
        return list(Severity).index(self)


class Reference(BaseModel):
    """A pointer into a standard, e.g. OWASP ASVS 5.0 requirement 3.4.1."""

    model_config = ConfigDict(frozen=True)

    standard: str
    id: str
    url: str | None = None


class Finding(BaseModel):
    """One problem found on the target."""

    model_config = ConfigDict(frozen=True)

    id: str = Field(pattern=r"^WG-[A-Z0-9-]+$")
    title: str
    severity: Severity
    category: str
    url: str
    evidence: str = ""
    remediation: str = ""
    references: tuple[Reference, ...] = ()


class RedirectHop(BaseModel):
    """One redirect response on the way to the final page.

    `location` is the absolute URL the redirect pointed to. `followed` is
    false when WebGuard refused to go there; `blocked_reason` says why
    (out of scope, not HTTP(S), redirect loop, redirect limit, budget).
    """

    url: str
    status: int
    location: str | None
    followed: bool
    blocked_reason: str | None = None


class HTTPResponse(BaseModel):
    """What one request got back. The body is kept for checks but never serialized."""

    url: str
    status: int
    http_version: str
    headers: list[tuple[str, str]]
    elapsed_ms: int
    body_bytes: int
    truncated: bool
    body_excerpt: str
    body: bytes = Field(default=b"", exclude=True, repr=False)

    def header(self, name: str) -> str | None:
        """First value of a header (case-insensitive), or None."""
        values = self.header_all(name)
        return values[0] if values else None

    def header_all(self, name: str) -> list[str]:
        """Every value of a header (case-insensitive), in the order received."""
        wanted = name.lower()
        return [value for key, value in self.headers if key.lower() == wanted]

    @property
    def set_cookies(self) -> list[str]:
        return self.header_all("set-cookie")


class Fetch(BaseModel):
    """One logical fetch: the URL asked for, every redirect, and where it ended.

    `response` is the last response received: the final page, or the redirect
    that WebGuard declined to follow. It is None only when `error` is set and
    nothing came back at all.
    """

    requested_url: str
    chain: list[RedirectHop] = Field(default_factory=list)
    response: HTTPResponse | None = None
    error: str | None = None

    @property
    def final_url(self) -> str | None:
        return self.response.url if self.response else None


class Observation(BaseModel):
    """Everything WebGuard recorded about the target; the only input checks see."""

    target: str
    page: Fetch
    requests_made: int


class ScopeSummary(BaseModel):
    name: str
    allow: list[str]


class ScanReport(BaseModel):
    """Top-level report document (schema stabilised in milestone 6)."""

    tool: str = "webguard"
    version: str
    started_at: datetime
    finished_at: datetime
    target: str
    scope: ScopeSummary
    observation: Observation
    findings: list[Finding] = Field(default_factory=list)
