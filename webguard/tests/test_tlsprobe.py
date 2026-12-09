from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from tests.tlsfixtures import Issued, make_ca, make_leaf, tls_server
from webguard.tlsprobe import TLSProbe, hostname_matches


@pytest.fixture(scope="module")
def ca() -> Issued:
    return make_ca()


def probe(ca: Issued) -> TLSProbe:
    return TLSProbe(5.0, cadata=ca.pem())


def test_trusted_certificate(ca: Issued, tmp_path: Path) -> None:
    leaf = make_leaf(ca=ca)
    p = probe(ca)
    with tls_server(leaf, tmp_path) as port:
        info = p.inspect("127.0.0.1", port)
    assert info.error is None
    assert info.version in ("TLSv1.2", "TLSv1.3")
    assert info.cipher
    assert info.verified, info.verify_error
    assert info.hostname_match is True
    assert not info.self_signed
    assert info.sans == ["IP:127.0.0.1"]
    assert info.key_type == "ECDSA secp256r1"
    assert info.key_bits == 256
    assert info.signature_algorithm == "ecdsa-with-SHA256"
    assert info.issuer == "CN=WebGuard Test CA"
    assert info.legacy_protocols == {"TLSv1": "refused", "TLSv1.1": "refused"}
    assert p.handshakes == 4


def test_self_signed(ca: Issued, tmp_path: Path) -> None:
    with tls_server(make_leaf(ca=None), tmp_path) as port:
        info = probe(ca).inspect("127.0.0.1", port)
    assert info.self_signed
    assert not info.verified
    assert info.verify_error is not None
    assert "self-signed" in info.verify_error or "self signed" in info.verify_error


def test_unknown_issuer(tmp_path: Path) -> None:
    other_ca = make_ca()
    trusted_ca = make_ca()
    with tls_server(make_leaf(ca=other_ca), tmp_path) as port:
        info = TLSProbe(5.0, cadata=trusted_ca.pem()).inspect("127.0.0.1", port)
    assert not info.verified
    assert not info.self_signed


def test_hostname_mismatch(ca: Issued, tmp_path: Path) -> None:
    with tls_server(make_leaf(ca=ca, sans=("DNS:other.test",)), tmp_path) as port:
        info = probe(ca).inspect("127.0.0.1", port)
    assert info.verified  # the chain is fine; only the name is wrong
    assert info.hostname_match is False


def test_expired(ca: Issued, tmp_path: Path) -> None:
    leaf = make_leaf(ca=ca, valid_from=timedelta(days=-100), valid_for=timedelta(days=10))
    with tls_server(leaf, tmp_path) as port:
        info = probe(ca).inspect("127.0.0.1", port)
    assert not info.verified
    assert info.verify_error is not None
    assert "expired" in info.verify_error
    assert info.not_after is not None


def test_weak_key(ca: Issued, tmp_path: Path) -> None:
    # cryptography refuses to sign with SHA-1, so SHA-1 detection is tested in test_tls_checks.
    small = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 - testing detection
    with tls_server(make_leaf(ca=None, key=small), tmp_path) as port:
        info = probe(ca).inspect("127.0.0.1", port)
    assert info.error is None, info.error
    assert (info.key_type, info.key_bits) == ("RSA", 1024)
    assert info.signature_algorithm == "sha256WithRSAEncryption"


def test_legacy_protocols_accepted(ca: Issued, tmp_path: Path) -> None:
    leaf = make_leaf(ca=ca)
    with tls_server(leaf, tmp_path, versions=("TLSv1", "TLSv1_3")) as port:
        info = probe(ca).inspect("127.0.0.1", port)
    if "not tested" in info.legacy_protocols.values():
        pytest.skip("this OpenSSL build cannot offer TLS 1.0/1.1")
    assert info.legacy_protocols == {"TLSv1": "accepted", "TLSv1.1": "accepted"}


def test_no_tls_listener(ca: Issued) -> None:
    import socket

    with socket.create_server(("127.0.0.1", 0)) as s:
        port = s.getsockname()[1]
    info = probe(ca).inspect("127.0.0.1", port)  # nothing listens there any more
    assert info.error is not None
    assert info.version is None


def test_pacing_hook_runs_before_every_handshake(ca: Issued, tmp_path: Path) -> None:
    calls: list[int] = []
    p = TLSProbe(5.0, cadata=ca.pem(), pace=lambda: calls.append(1))
    with tls_server(make_leaf(ca=ca), tmp_path) as port:
        p.inspect("127.0.0.1", port)
    assert len(calls) == p.handshakes == 4


@pytest.mark.parametrize(
    ("host", "sans", "expected"),
    [
        ("www.site.test", ["DNS:www.site.test"], True),
        ("WWW.Site.Test.", ["DNS:www.site.test"], True),
        ("www.site.test", ["DNS:*.site.test"], True),
        ("a.b.site.test", ["DNS:*.site.test"], False),  # one label only
        ("site.test", ["DNS:*.site.test"], False),
        ("site.com", ["DNS:*.com"], False),  # no TLD wildcards
        ("127.0.0.1", ["IP:127.0.0.1"], True),
        ("127.0.0.1", ["DNS:127.0.0.1"], False),  # IPs need IP SANs
        ("::1", ["IP:::1"], True),
        ("www.site.test", [], False),
    ],
)
def test_hostname_matches(host: str, sans: list[str], expected: bool) -> None:
    assert hostname_matches(host, sans) is expected
