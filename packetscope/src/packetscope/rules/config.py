"""Rule configuration: YAML in, validated Pydantic models out.

Every rule has defaults, so no file is needed. A rules file overrides only
what it names. Unknown keys are errors, so a misspelled threshold
(`min_port: 5`) fails loudly instead of being silently ignored.

    packetscope rules --yaml > my-rules.yaml     # the defaults, to edit
    packetscope analyze capture.pcap --rules my-rules.yaml
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from packetscope.models import Severity


class ConfigError(Exception):
    """The rules file cannot be read or is not valid."""


class RuleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    enabled: bool = True
    severity: Severity

    @field_validator("severity", mode="before")
    @classmethod
    def _any_case(cls, value: object) -> object:
        return value.lower() if isinstance(value, str) else value


class PortScanConfig(RuleConfig):
    severity: Severity = Severity.MEDIUM
    window_s: float = Field(60, gt=0, description="sliding window the probes must fall in")
    min_ports: int = Field(20, ge=2, description="distinct ports probed on one host (vertical)")
    min_hosts: int = Field(20, ge=2, description="distinct hosts probed on one port (horizontal)")


class DnsBurstConfig(RuleConfig):
    severity: Severity = Severity.LOW
    min_per_minute: int = Field(100, ge=1, description="queries by one host in any 60 s")


class DnsTunnelConfig(RuleConfig):
    severity: Severity = Severity.HIGH
    min_names: int = Field(20, ge=2, description="distinct names under one parent domain")
    min_entropy: float = Field(
        4.0, gt=0, le=8, description="mean bits/char of long first labels, enough on its own"
    )
    min_label_len: int = Field(40, ge=1, le=63, description="longest label (DNS allows 63)")
    min_long_label_entropy: float = Field(
        3.5, gt=0, le=8, description="entropy needed together with labels that long"
    )
    allow_domains: tuple[str, ...] = Field((), description="parent domains never reported")

    @field_validator("allow_domains")
    @classmethod
    def _lower(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(v.lower().rstrip(".") for v in value)


class DnsNxdomainConfig(RuleConfig):
    severity: Severity = Severity.MEDIUM
    min_rate: float = Field(0.5, gt=0, le=1, description="NXDOMAIN share of answered lookups")
    min_answered: int = Field(20, ge=1, description="answered lookups before a rate counts")


class BeaconConfig(RuleConfig):
    severity: Severity = Severity.MEDIUM
    min_connections: int = Field(8, ge=3, description="check-ins to one destination")
    min_span_s: float = Field(300, gt=0, description="time from first to last connection")
    min_interval_s: float = Field(5, ge=0, description="mean gap; shorter is a burst, not a beacon")
    max_jitter: float = Field(0.15, gt=0, description="standard deviation / mean of the gaps")
    allow_ports: tuple[int, ...] = Field(
        (53, 123, 137, 138, 1900, 5353, 5355),
        description="server ports never reported: DNS, NTP, NetBIOS, SSDP, mDNS, LLMNR",
    )
    allow_hosts: tuple[str, ...] = Field((), description="server addresses never reported")


class UnusualPortConfig(RuleConfig):
    severity: Severity = Severity.LOW
    expected_ports: dict[str, tuple[int, ...]] = Field(
        default_factory=lambda: {
            "http": (80, 8000, 8008, 8080, 3128),
            "tls": (443, 8443, 465, 563, 636, 853, 989, 990, 992, 993, 994, 995, 5061, 5223),
            "dns": (53, 5353, 5355),
            "ftp": (21,),
        },
        description="server ports each application is expected on",
    )
    check_tls_ports: bool = Field(True, description="report non-TLS data on 443 and 8443")
    allowed_server_ports: tuple[int, ...] = Field(
        (), description="if set, report any TCP/UDP server port not in it"
    )


class CleartextCredsConfig(RuleConfig):
    severity: Severity = Severity.HIGH
    http_basic: bool = Field(True, description="HTTP Authorization: Basic")
    http_other_auth: bool = Field(True, description="Bearer and other Authorization schemes")
    http_secret_fields: bool = Field(True, description="password-like query or form fields")
    ftp: bool = Field(True, description="FTP USER and PASS (anonymous FTP is never reported)")


class RulesConfig(BaseModel):
    """All rule settings. Field names are the keys of the YAML file."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    port_scan: PortScanConfig = PortScanConfig()
    dns_burst: DnsBurstConfig = DnsBurstConfig()
    dns_tunnel: DnsTunnelConfig = DnsTunnelConfig()
    dns_nxdomain: DnsNxdomainConfig = DnsNxdomainConfig()
    beacon: BeaconConfig = BeaconConfig()
    unusual_port: UnusualPortConfig = UnusualPortConfig()
    cleartext_creds: CleartextCredsConfig = CleartextCredsConfig()
    rare_tlds: tuple[str, ...] | None = Field(
        None, description="replaces the bundled rare-TLD list when set"
    )

    @field_validator("rare_tlds")
    @classmethod
    def _tlds(cls, value: tuple[str, ...] | None) -> tuple[str, ...] | None:
        return None if value is None else tuple(v.lower().lstrip(".") for v in value)


def load(path: Path | None) -> RulesConfig:
    """Defaults when path is None; otherwise the file's settings over the defaults."""
    if path is None:
        return RulesConfig()
    try:
        raw: Any = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as err:
        raise ConfigError(f"cannot read {path}: {err.strerror or err}") from None
    except yaml.YAMLError as err:
        raise ConfigError(f"{path} is not valid YAML: {err}") from None
    if raw is None:
        return RulesConfig()
    if not isinstance(raw, dict):
        raise ConfigError(f"{path}: expected a mapping of rule names to settings")
    try:
        return RulesConfig.model_validate(raw)
    except ValidationError as err:
        problems = "; ".join(
            f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in err.errors()
        )
        raise ConfigError(f"{path}: {problems}") from None


def to_yaml(config: RulesConfig) -> str:
    """The configuration as a YAML rules file."""
    return yaml.safe_dump(
        config.model_dump(mode="json", exclude_none=True), sort_keys=False, allow_unicode=False
    )
