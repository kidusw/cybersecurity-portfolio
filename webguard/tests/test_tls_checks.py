from datetime import UTC, datetime, timedelta

import pytest

from webguard.checks.tls import check_info
from webguard.models import Severity, TLSInfo

NOW = datetime(2026, 6, 1, tzinfo=UTC)


def info(**overrides: object) -> TLSInfo:
    fields: dict[str, object] = {
        "host": "site.test",
        "port": 443,
        "version": "TLSv1.3",
        "cipher": "TLS_AES_128_GCM_SHA256",
        "subject": "CN=site.test",
        "issuer": "CN=Some CA",
        "sans": ["DNS:site.test"],
        "not_before": NOW - timedelta(days=30),
        "not_after": NOW + timedelta(days=60),
        "key_type": "ECDSA secp256r1",
        "key_bits": 256,
        "signature_algorithm": "ecdsa-with-SHA256",
        "verified": True,
        "hostname_match": True,
        "legacy_protocols": {"TLSv1": "refused", "TLSv1.1": "refused"},
    }
    fields.update(overrides)
    return TLSInfo.model_validate(fields)


def ids(tls: TLSInfo) -> list[str]:
    return sorted(f.id for f in check_info(tls, NOW))


def test_healthy_tls_has_no_findings() -> None:
    assert check_info(info(), NOW) == []


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        (
            {
                "not_after": NOW - timedelta(days=1),
                "verified": False,
                "verify_error": "certificate has expired",
            },
            ["WG-TLS-EXPIRED"],  # not also UNTRUSTED: same cause
        ),
        (
            {
                "not_before": NOW + timedelta(days=2),
                "verified": False,
                "verify_error": "certificate is not yet valid",
            },
            ["WG-TLS-NOT-YET-VALID"],
        ),
        ({"not_after": NOW + timedelta(days=10)}, ["WG-TLS-EXPIRING-SOON"]),
        ({"not_after": NOW + timedelta(days=31)}, []),
        ({"hostname_match": False}, ["WG-TLS-HOSTNAME-MISMATCH"]),
        (
            {"verified": False, "verify_error": "unable to get local issuer certificate"},
            ["WG-TLS-UNTRUSTED"],
        ),
        (
            {"verified": False, "self_signed": True, "verify_error": "self-signed certificate"},
            ["WG-TLS-SELF-SIGNED"],
        ),
        (
            {
                "not_after": NOW - timedelta(days=1),
                "verified": False,
                "self_signed": True,
                "verify_error": "certificate has expired",
            },
            ["WG-TLS-EXPIRED", "WG-TLS-SELF-SIGNED"],
        ),
        (
            {"legacy_protocols": {"TLSv1": "accepted", "TLSv1.1": "refused"}},
            ["WG-TLS-LEGACY-PROTOCOL"],
        ),
        ({"legacy_protocols": {"TLSv1": "not tested", "TLSv1.1": "not tested"}}, []),
        ({"key_type": "RSA", "key_bits": 1024}, ["WG-TLS-WEAK-KEY"]),
        ({"key_type": "RSA", "key_bits": 2048}, []),
        ({"key_type": "ECDSA secp192r1", "key_bits": 192}, ["WG-TLS-WEAK-KEY"]),
        ({"key_type": "Ed25519", "key_bits": 256}, []),
        ({"signature_algorithm": "sha1WithRSAEncryption"}, ["WG-TLS-WEAK-SIGNATURE"]),
        ({"signature_algorithm": "md5WithRSAEncryption"}, ["WG-TLS-WEAK-SIGNATURE"]),
    ],
)
def test_rules(overrides: dict[str, object], expected: list[str]) -> None:
    assert ids(info(**overrides)) == expected


def test_severities_and_url() -> None:
    findings = check_info(
        info(port=8443, not_after=NOW - timedelta(days=1), legacy_protocols={"TLSv1": "accepted"}),
        NOW,
    )
    by_id = {f.id: f for f in findings}
    assert by_id["WG-TLS-EXPIRED"].severity == Severity.CRITICAL
    assert by_id["WG-TLS-LEGACY-PROTOCOL"].severity == Severity.MEDIUM
    assert by_id["WG-TLS-EXPIRED"].url == "https://site.test:8443/"
    assert "TLSv1" in by_id["WG-TLS-LEGACY-PROTOCOL"].evidence
