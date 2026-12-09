"""Data models shared by checks, scoring and reporters.

Findings are what checks produce; Fetch, Observation and ScanReport hold what
the scanner recorded and what goes into the report (see docs/design.md).
"""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_serializer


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
    fixes: dict[str, str] = Field(default_factory=dict)
    """Configuration snippets by server ("nginx", "apache")."""


def mask_set_cookie(value: str) -> str:
    """ "sid=abc; Path=/; Secure" -> "sid=***; Path=/; Secure"."""
    first, sep, rest = value.partition(";")
    name = first.partition("=")[0].strip()
    return f"{name}=***{sep}{rest}"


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
    set_cookies: list[str] = Field(default_factory=list, exclude=True, repr=False)
    """Cookies set by this redirect, for the cookie checks (values never serialized)."""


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

    @field_serializer("headers")
    def _mask_cookies(self, headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
        """Reports never carry cookie values: they may be live session tokens."""
        return [
            (key, mask_set_cookie(value) if key.lower() == "set-cookie" else value)
            for key, value in headers
        ]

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


class TLSInfo(BaseModel):
    """What the TLS probe saw on host:port. `error` is set when no handshake succeeded."""

    host: str
    port: int
    error: str | None = None
    version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    serial_number: str | None = None
    sans: list[str] = Field(default_factory=list)
    not_before: datetime | None = None
    not_after: datetime | None = None
    key_type: str | None = None
    key_bits: int | None = None
    signature_algorithm: str | None = None
    self_signed: bool = False
    verified: bool = False
    verify_error: str | None = None
    hostname_match: bool | None = None
    legacy_protocols: dict[str, str] = Field(default_factory=dict)
    """"TLSv1"/"TLSv1.1" -> "accepted", "refused" or "not tested"."""


class Observation(BaseModel):
    """Everything WebGuard recorded about the target; the only input checks see."""

    target: str
    page: Fetch
    http_twin: Fetch | None = None
    """The http:// version of an https target, to check it redirects to HTTPS."""
    http_twin_note: str | None = None
    """Why there is no http_twin (e.g. non-default port)."""
    tls: TLSInfo | None = None
    missing_page: Fetch | None = None
    """A random path that should not exist: baseline for soft-404s and error pages."""
    probes: dict[str, Fetch] = Field(default_factory=dict)
    """Fixed exposure probes by path ("/.git/HEAD", "/.env")."""
    requests_made: int
    tls_handshakes: int = 0


class ScopeSummary(BaseModel):
    name: str
    allow: list[str]


class Score(BaseModel):
    """0-100 score and A-F grade; see scoring.py for the rules."""

    score: int
    grade: str
    deductions: dict[str, int] = Field(default_factory=dict)
    """Points lost per category, after the per-category cap."""
    capped_by_critical: bool = False
    """True when a critical finding forced the grade to F."""


SCHEMA_VERSION = "1.0"


class ScanReport(BaseModel):
    """Top-level report document. The schema is described in docs/report-schema.md.

    schema_version changes only when a field is removed or changes meaning;
    new optional fields keep it.
    """

    schema_version: str = SCHEMA_VERSION
    tool: str = "webguard"
    version: str
    started_at: datetime
    finished_at: datetime
    target: str
    scope: ScopeSummary
    observation: Observation
    findings: list[Finding] = Field(default_factory=list)
    score: Score
