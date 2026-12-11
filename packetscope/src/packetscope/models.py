"""Data models shared by extraction, analysis, rules and reporters.

Skeleton for milestone 0; packet, flow, DNS and report models arrive with
the milestones that produce them (docs/PLAN.md).
"""

from __future__ import annotations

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
    """A pointer into a framework, e.g. MITRE ATT&CK T1046 or CWE-319."""

    model_config = ConfigDict(frozen=True)

    framework: str
    id: str
    url: str | None = None


class Finding(BaseModel):
    """One suspicious pattern, explained with the numbers that triggered it."""

    model_config = ConfigDict(frozen=True)

    rule_id: str = Field(pattern=r"^PS-[A-Z0-9-]+$")
    title: str
    severity: Severity
    explanation: str
    evidence: dict[str, object] = Field(default_factory=dict)
    references: tuple[Reference, ...] = ()


class ProtocolShare(BaseModel):
    """How much of the capture one protocol accounts for."""

    model_config = ConfigDict(frozen=True)

    protocol: str
    packets: int
    bytes: int
    packet_share: float = Field(ge=0, le=1)
    byte_share: float = Field(ge=0, le=1)


class Talker(BaseModel):
    """Traffic to and from one IP address."""

    model_config = ConfigDict(frozen=True)

    address: str
    packets_sent: int
    packets_received: int
    bytes_sent: int
    bytes_received: int
    peers: int  # distinct addresses it exchanged packets with

    @property
    def bytes_total(self) -> int:
        return self.bytes_sent + self.bytes_received


class FlowSummary(BaseModel):
    """One flow (connection) in the top-flows table."""

    model_config = ConfigDict(frozen=True)

    proto: str
    client: str
    client_port: int | None
    server: str
    server_port: int | None
    app: str | None  # from the payload
    service: str | None  # from the server port
    state: str | None  # TCP only
    name: str | None  # TLS server name or HTTP Host
    packets: int
    bytes: int
    duration_s: float


class Applications(BaseModel):
    """What the payloads showed, counted."""

    model_config = ConfigDict(frozen=True)

    dns_queries: int
    dns_responses: int
    dns_nxdomain: int
    dns_undecodable: int
    http_requests: int
    tls_client_hellos: int
    tls_with_sni: int
    ftp_commands: int


class DnsHost(BaseModel):
    """DNS activity of one client."""

    model_config = ConfigDict(frozen=True)

    client: str
    queries: int
    peak_per_minute: int  # most queries in any 60-second window
    answered: int
    nxdomain: int
    nxdomain_rate: float | None  # None when too few answers to mean anything
    unique_names: int
    max_label_len: int


class DnsDomain(BaseModel):
    """Names queried under one parent (registered) domain."""

    model_config = ConfigDict(frozen=True)

    parent: str
    queries: int
    unique_subdomains: int
    clients: int
    nxdomain: int
    max_label_len: int
    mean_entropy: float | None  # bits per character of long first labels
    top_qtype: str | None
    reverse: bool  # in-addr.arpa / ip6.arpa: names are addresses


class TldUse(BaseModel):
    model_config = ConfigDict(frozen=True)

    tld: str
    queries: int
    names: int
    clients: int
