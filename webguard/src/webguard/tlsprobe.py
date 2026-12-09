"""TLS inspection: what a server presents, and whether a browser would trust it.

The probe makes up to four handshakes, each paced like an HTTP request:

1. **Inspect** with verification off and every protocol and cipher allowed, so
   a broken or weak setup is still seen. Records version, cipher and the leaf
   certificate.
2. **Verify** the chain against the system trust store (or a test CA). The
   hostname is checked separately against the certificate's SANs, so "wrong
   name" and "untrusted issuer" are reported as two different problems.
3. and 4. **Legacy**: one handshake limited to TLS 1.0 and one to TLS 1.1. If
   the local OpenSSL cannot offer a version at all, it is "not tested"
   rather than guessed.

Python's ssl module cannot verify at a chosen time, so an expired
certificate also fails verification; the TLS checks report it as expired,
not as untrusted.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import ssl
import warnings
from collections.abc import Callable

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

from webguard.models import TLSInfo

_LEGACY = (("TLSv1", "TLSv1"), ("TLSv1.1", "TLSv1_1"))
_ALL_CIPHERS = "ALL:@SECLEVEL=0"
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def _clean(text: str, limit: int = 256) -> str:
    """Certificate text is chosen by whoever made the certificate."""
    return _CONTROL.sub(" ", text)[:limit]


def _describe(err: BaseException) -> str:
    if isinstance(err, ssl.SSLCertVerificationError):
        return err.verify_message or str(err)
    if isinstance(err, ssl.SSLError) and err.reason:
        return f"{type(err).__name__}: {err.reason}"
    return f"{type(err).__name__}: {err}" if str(err) else type(err).__name__


def _context(*, verify: bool, cadata: str | None, version: str | None = None) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False  # hostnames are matched separately, see module docstring
    if verify:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_default_certs()
        if cadata is not None:  # --ca-file: a private CA trusted in addition
            ctx.load_verify_locations(cadata=cadata)
    else:
        ctx.verify_mode = ssl.CERT_NONE
    with warnings.catch_warnings():  # TLS 1.0/1.1 are deprecated: that is what we probe for
        warnings.simplefilter("ignore", DeprecationWarning)
        if version is None:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
        else:
            pinned = getattr(ssl.TLSVersion, version)
            ctx.minimum_version = pinned
            ctx.maximum_version = pinned
    ctx.set_ciphers(_ALL_CIPHERS)
    return ctx


def hostname_matches(host: str, sans: list[str]) -> bool:
    """RFC 6125 matching against SANs ("DNS:..." / "IP:..."); the CN is ignored like browsers do."""
    host = host.lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        ip = None
    for san in sans:
        kind, _, value = san.partition(":")
        if ip is not None:
            if kind == "IP" and ipaddress.ip_address(value) == ip:
                return True
            continue
        if kind != "DNS":
            continue
        pattern = value.lower().rstrip(".")
        if pattern == host:
            return True
        # A wildcard covers exactly one, left-most label, and never a bare TLD (*.com).
        if (
            pattern.startswith("*.")
            and pattern.count(".") >= 2
            and "." in host
            and host.split(".", 1)[1] == pattern[2:]
        ):
            return True
    return False


def _sans(cert: x509.Certificate) -> list[str]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    names = [f"DNS:{_clean(n)}" for n in ext.get_values_for_type(x509.DNSName)]
    names += [f"IP:{ip}" for ip in ext.get_values_for_type(x509.IPAddress)]
    return names[:100]


def _key(cert: x509.Certificate) -> tuple[str, int | None]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey):
        return "RSA", key.key_size
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"ECDSA {key.curve.name}", key.curve.key_size
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448", 456
    if isinstance(key, dsa.DSAPublicKey):
        return "DSA", key.key_size
    return type(key).__name__, None


def _signature_algorithm(cert: x509.Certificate) -> str:
    try:
        name = cert.signature_algorithm_oid._name  # e.g. "sha256WithRSAEncryption"
    except AttributeError:  # pragma: no cover - defensive
        name = None
    return str(name or cert.signature_algorithm_oid.dotted_string)


def _self_signed(cert: x509.Certificate) -> bool:
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


class TLSProbe:
    def __init__(
        self,
        timeout: float,
        *,
        cadata: str | None = None,
        pace: Callable[[], None] = lambda: None,
    ) -> None:
        self._timeout = timeout
        self._cadata = cadata
        self._pace = pace
        self.handshakes = 0

    def _handshake(
        self, host: str, port: int, ctx: ssl.SSLContext, sni: str | None
    ) -> tuple[str | None, str | None, bytes | None]:
        self._pace()
        self.handshakes += 1
        with (
            socket.create_connection((host, port), timeout=self._timeout) as raw,
            ctx.wrap_socket(raw, server_hostname=sni) as tls,
        ):
            cipher = tls.cipher()
            return tls.version(), cipher[0] if cipher else None, tls.getpeercert(binary_form=True)

    def inspect(self, host: str, port: int) -> TLSInfo:
        host = host.strip("[]")
        try:
            ipaddress.ip_address(host)
            sni = None  # SNI must not carry an IP address
        except ValueError:
            sni = host

        info = TLSInfo(host=host, port=port)
        try:
            version, cipher, der = self._handshake(
                host, port, _context(verify=False, cadata=self._cadata), sni
            )
        except (OSError, ssl.SSLError) as err:
            info.error = _describe(err)
            return info
        info.version, info.cipher = version, cipher

        if der:
            cert = x509.load_der_x509_certificate(der)
            info.subject = _clean(cert.subject.rfc4514_string())
            info.issuer = _clean(cert.issuer.rfc4514_string())
            info.serial_number = format(cert.serial_number, "x")
            info.sans = _sans(cert)
            info.not_before = cert.not_valid_before_utc
            info.not_after = cert.not_valid_after_utc
            info.key_type, info.key_bits = _key(cert)
            info.signature_algorithm = _signature_algorithm(cert)
            info.self_signed = _self_signed(cert)
            info.hostname_match = hostname_matches(host, info.sans)

        try:
            self._handshake(host, port, _context(verify=True, cadata=self._cadata), sni)
            info.verified = True
        except (OSError, ssl.SSLError) as err:
            info.verify_error = _describe(err)

        for label, attr in _LEGACY:
            info.legacy_protocols[label] = self._legacy(host, port, attr, sni)
        return info

    def _legacy(self, host: str, port: int, version: str, sni: str | None) -> str:
        try:
            ctx = _context(verify=False, cadata=self._cadata, version=version)
        except (ValueError, ssl.SSLError, AttributeError):
            return "not tested"  # this OpenSSL build cannot offer the version at all
        try:
            self._handshake(host, port, ctx, sni)
        except ssl.SSLError as err:
            return "not tested" if err.reason == "NO_PROTOCOLS_AVAILABLE" else "refused"
        except (ConnectionResetError, ConnectionAbortedError, EOFError):
            return "refused"
        except OSError:
            return "not tested"  # timeout or network trouble: no conclusion
        return "accepted"
