"""Application-layer events from packet payloads: DNS, HTTP, TLS ClientHello, FTP.

One packet is looked at on its own (no TCP reassembly), and only the fields
listed in the event classes are kept; the payload itself is dropped.

Two rules apply to everything taken from a payload, because a capture is
untrusted and may contain other people's secrets:

- Text is made safe to print: control characters (including ESC, which
  starts terminal escape sequences) are shown as \\xNN, and length is capped.
  Display layers still escape for their own format (Rich markup, HTML).
- Credentials are masked here, before anything is stored: a username keeps
  its first two characters (`ad***`), a password or token becomes `****`.

DNS is decoded with Scapy's DNS layer (decision from the milestone 1 review);
HTTP, TLS and FTP are parsed directly.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qsl

from packetscope import tlshello
from packetscope.decode import Decoded, payload

logging.getLogger("scapy.loading").setLevel(logging.ERROR)  # see reader.py

from scapy.layers.dns import DNS, dnstypes  # noqa: E402

DNS_PORTS = frozenset({53, 5353})
FTP_PORT = 21
HTTP_METHODS = frozenset(
    {b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH", b"CONNECT", b"TRACE"}
)
MAX_TEXT = 256
MAX_PATH = 512
MAX_ANSWERS = 32
MAX_FTP_LINES = 8
MAX_HEADER_BYTES = 8192
SECRET_NAME = re.compile(r"pass|pwd|secret|token|api[-_]?key|auth|credential", re.IGNORECASE)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def clean(text: str, limit: int = MAX_TEXT) -> str:
    """Escape control characters and cap the length of text from a capture."""
    text = _CONTROL.sub(lambda m: f"\\x{ord(m.group()):02x}", text)
    return text if len(text) <= limit else text[: limit - 3] + "..."


def text(raw: bytes, limit: int = MAX_TEXT) -> str:
    return clean(raw.decode("ascii", errors="backslashreplace"), limit)


def mask_user(user: str) -> str:
    return (user[:2] if len(user) > 2 else "") + "***"


ANONYMOUS_USERS = frozenset({"anonymous", "ftp"})  # public FTP logins: not secrets, kept as-is
MASKED_SECRET = "****"  # noqa: S105 - the mask shown instead of a secret, not a secret


@dataclass(slots=True, frozen=True)
class Endpoints:
    index: int  # row in the packets DataFrame
    ts_ns: int
    src: str
    dst: str
    sport: int
    dport: int


@dataclass(slots=True, frozen=True)
class DnsEvent:
    at: Endpoints
    transport: str  # udp or tcp
    id: int
    response: bool
    qname: str | None  # lower case, no trailing dot; "." for the root
    qtype: str | None  # A, AAAA, TXT, ... or the number
    rcode: int  # 0 NOERROR, 3 NXDOMAIN, ...
    answers: int
    answer_addresses: tuple[str, ...] = ()


@dataclass(slots=True, frozen=True)
class HttpRequest:
    at: Endpoints
    method: str
    host: str | None
    path: str  # without the query string
    user_agent: str | None
    auth_scheme: str | None  # Basic, Bearer, ... when an Authorization header is present
    credential: str | None  # masked, e.g. "ad***:****" for Basic
    secret_fields: tuple[str, ...] = ()  # names (never values) of password-like parameters


@dataclass(slots=True, frozen=True)
class TlsHello:
    at: Endpoints
    sni: str | None
    version: str
    complete: bool


@dataclass(slots=True, frozen=True)
class FtpCommand:
    at: Endpoints
    command: str
    argument: str | None  # masked for USER and PASS


@dataclass
class Events:
    dns: list[DnsEvent] = field(default_factory=list)
    http: list[HttpRequest] = field(default_factory=list)
    tls: list[TlsHello] = field(default_factory=list)
    ftp: list[FtpCommand] = field(default_factory=list)
    dns_errors: int = 0  # port-53 payloads Scapy could not decode at all


def extract(index: int, ts_ns: int, d: Decoded, data: bytes, events: Events) -> str | None:
    """Record any application event in this packet; return its app label or None."""
    if d.payload_len == 0 or d.sport is None or d.dport is None or d.src is None or d.dst is None:
        return None
    body = payload(d, data)
    at = Endpoints(index, ts_ns, d.src, d.dst, d.sport, d.dport)
    if d.sport in DNS_PORTS or d.dport in DNS_PORTS:
        return _dns(at, d.proto or "", body, events)
    if d.proto != "tcp":
        return None
    hello = tlshello.parse(body)
    if hello is not None:
        sni = clean(hello.sni) if hello.sni is not None else None
        events.tls.append(TlsHello(at, sni, hello.version, hello.complete))
        return "tls"
    request = _http(at, body)
    if request is not None:
        events.http.append(request)
        return "http"
    if d.dport == FTP_PORT:
        commands = _ftp(at, body)
        if commands:
            events.ftp.extend(commands)
            return "ftp"
    return None


def _dns(at: Endpoints, transport: str, body: bytes, events: Events) -> str | None:
    if transport == "tcp":  # DNS over TCP: a 2-byte length prefix per message
        if len(body) < 2:
            return None
        size = int.from_bytes(body[:2], "big")
        body = body[2 : 2 + size]
    if len(body) < 12:  # shorter than a DNS header
        events.dns_errors += 1
        return None
    try:
        msg = DNS(body)
        question = msg.qd[0] if msg.qd else None
        qname = question.qname.decode("ascii", errors="backslashreplace") if question else None
        qtype = dnstypes.get(question.qtype, str(question.qtype)) if question else None
        addresses = tuple(
            str(rr.rdata) for rr in list(msg.an or [])[:MAX_ANSWERS] if rr.type in (1, 28)
        )
        event = DnsEvent(
            at=at,
            transport=transport,
            id=int(msg.id),
            response=bool(msg.qr),
            qname=_dns_name(qname) if qname is not None else None,
            qtype=qtype,
            rcode=int(msg.rcode),
            answers=int(msg.ancount),
            answer_addresses=addresses,
        )
    except Exception:  # Scapy raises assorted errors on hostile DNS
        events.dns_errors += 1
        return None
    events.dns.append(event)
    return "dns"


def _dns_name(name: str) -> str:
    name = clean(name.lower().rstrip("."))
    return name or "."


def _http(at: Endpoints, body: bytes) -> HttpRequest | None:
    method, sep, _ = body[:8].partition(b" ")
    if not sep or method not in HTTP_METHODS:
        return None
    head, _, rest = body[:MAX_HEADER_BYTES].partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    parts = lines[0].split(b" ")
    if len(parts) != 3 or not parts[2].startswith(b"HTTP/1."):
        return None
    headers: dict[bytes, bytes] = {}
    for line in lines[1:]:
        name, colon, value = line.partition(b":")
        if colon:
            headers.setdefault(name.strip().lower(), value.strip())
    target = parts[1].decode("ascii", errors="backslashreplace")
    path, _, query = target.partition("?")
    secret_fields = _secret_names(query)
    content_type = headers.get(b"content-type", b"").lower()
    if content_type.startswith(b"application/x-www-form-urlencoded"):
        secret_fields += _secret_names(rest.decode("ascii", errors="ignore"))
    scheme, credential = _authorization(headers.get(b"authorization"))
    return HttpRequest(
        at=at,
        method=method.decode("ascii"),
        host=text(headers[b"host"]) if b"host" in headers else None,
        path=clean(path, MAX_PATH),
        user_agent=text(headers[b"user-agent"]) if b"user-agent" in headers else None,
        auth_scheme=scheme,
        credential=credential,
        secret_fields=tuple(dict.fromkeys(secret_fields)),
    )


def _secret_names(query: str) -> tuple[str, ...]:
    pairs = parse_qsl(query, keep_blank_values=True, max_num_fields=100)
    return tuple(clean(name, 64) for name, _ in pairs if SECRET_NAME.search(name))


def _authorization(value: bytes | None) -> tuple[str | None, str | None]:
    if value is None:
        return None, None
    scheme, _, token = value.partition(b" ")
    name = text(scheme, 32)
    if scheme.lower() != b"basic":
        return name, MASKED_SECRET
    try:
        decoded = base64.b64decode(token.strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return name, "(undecodable)"
    user, _, _ = decoded.partition(":")
    return name, f"{clean(mask_user(user), 64)}:{MASKED_SECRET}"


def _ftp(at: Endpoints, body: bytes) -> list[FtpCommand]:
    commands = []
    for line in body.split(b"\r\n")[:MAX_FTP_LINES]:
        verb, _, arg = line.partition(b" ")
        if not (3 <= len(verb) <= 4 and verb.isalpha() and verb.isascii()):
            continue
        command = verb.decode("ascii").upper()
        argument: str | None = text(arg) if arg else None
        if command == "USER" and argument is not None and argument.lower() not in ANONYMOUS_USERS:
            argument = clean(mask_user(arg.decode("utf-8", errors="replace")), 64)
        elif command == "PASS":
            argument = MASKED_SECRET
        commands.append(FtpCommand(at, command, argument))
    return commands
