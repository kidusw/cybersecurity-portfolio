"""TLS certificate and protocol checks on what the TLS probe recorded."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from webguard.checks.catalog import spec
from webguard.models import Finding, Observation, TLSInfo

EXPIRY_WARNING = timedelta(days=30)
_MIN_BITS = {"RSA": 2048, "DSA": 2048}
_MIN_EC_BITS = 256


def check(obs: Observation) -> list[Finding]:
    if obs.tls is None or obs.tls.error is not None:
        return []  # no handshake: the transport check decides what that means
    return check_info(obs.tls, datetime.now(UTC))


def _url(info: TLSInfo) -> str:
    host = f"[{info.host}]" if ":" in info.host else info.host
    return f"https://{host}/" if info.port == 443 else f"https://{host}:{info.port}/"


def check_info(info: TLSInfo, now: datetime) -> list[Finding]:
    url = _url(info)
    cert = f"subject {info.subject}, issuer {info.issuer}"
    findings: list[Finding] = []

    date_problem = False
    if info.not_after is not None and info.not_after < now:
        date_problem = True
        findings.append(
            spec("WG-TLS-EXPIRED").finding(url, f"expired {info.not_after:%Y-%m-%d}; {cert}")
        )
    elif info.not_before is not None and info.not_before > now:
        date_problem = True
        findings.append(
            spec("WG-TLS-NOT-YET-VALID").finding(
                url, f"valid from {info.not_before:%Y-%m-%d}; {cert}"
            )
        )
    elif info.not_after is not None and info.not_after - now < EXPIRY_WARNING:
        days = (info.not_after - now).days
        findings.append(
            spec("WG-TLS-EXPIRING-SOON").finding(
                url, f"expires {info.not_after:%Y-%m-%d} (in {days} days); {cert}"
            )
        )

    if info.hostname_match is False:
        sans = ", ".join(info.sans) or "no Subject Alternative Names"
        findings.append(
            spec("WG-TLS-HOSTNAME-MISMATCH").finding(url, f"{info.host} not in: {sans}")
        )

    if not info.verified:
        error = info.verify_error or "verification failed"
        if info.self_signed:
            findings.append(spec("WG-TLS-SELF-SIGNED").finding(url, f"{cert}; {error}"))
        elif not (date_problem and _is_date_error(error)):
            # An expired certificate also fails verification; EXPIRED already says why.
            findings.append(spec("WG-TLS-UNTRUSTED").finding(url, f"{cert}; {error}"))

    accepted = [v for v, result in info.legacy_protocols.items() if result == "accepted"]
    if accepted:
        findings.append(
            spec("WG-TLS-LEGACY-PROTOCOL").finding(
                url, f"handshake succeeded with {' and '.join(accepted)}"
            )
        )

    if info.key_type and info.key_bits:
        minimum = (
            _MIN_EC_BITS if info.key_type.startswith("ECDSA") else _MIN_BITS.get(info.key_type)
        )
        if minimum and info.key_bits < minimum:
            findings.append(
                spec("WG-TLS-WEAK-KEY").finding(
                    url, f"{info.key_type} {info.key_bits} bits (minimum {minimum})"
                )
            )

    algorithm = (info.signature_algorithm or "").lower()
    if "sha1" in algorithm or "md5" in algorithm:
        findings.append(
            spec("WG-TLS-WEAK-SIGNATURE").finding(
                url, f"signature algorithm {info.signature_algorithm}"
            )
        )
    return findings


def _is_date_error(error: str) -> bool:
    lowered = error.lower()
    return "expired" in lowered or "not yet valid" in lowered
