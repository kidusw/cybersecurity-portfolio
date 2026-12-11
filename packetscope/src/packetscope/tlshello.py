"""Read the server name (SNI) out of a TLS ClientHello, from raw bytes.

Only the first TCP segment of a connection is seen (no reassembly), so the
parser reads as far as the captured bytes go: a ClientHello cut off before
its server_name extension yields no name, never an error. Every length
field is checked against the data actually present and against the
enclosing structure, so a lying length cannot move the parser outside the
buffer or into a neighbouring field. Standard library only.

Layout (RFC 8446 section 4.1.2, RFC 6066 section 3):

    record:     type(1)=22 version(2) length(2)
    handshake:  type(1)=1 length(3)
    hello:      version(2) random(32) session_id<0..32> cipher_suites<2..>
                compression<1..> extensions<0..>   (vectors carry their length)
    extension:  type(2) length(2) data
    SNI (type 0): list_length(2) { name_type(1)=0 name<1..2^16-1> }
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

RECORD_HANDSHAKE = 22
HANDSHAKE_CLIENT_HELLO = 1
EXT_SERVER_NAME = 0
EXT_SUPPORTED_VERSIONS = 43
NAME_TYPE_HOST = 0
MAX_SNI = 255  # a DNS name is at most 253 characters

VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

_U16 = struct.Struct("!H")


@dataclass(slots=True, frozen=True)
class ClientHello:
    sni: str | None  # None when absent or not captured
    version: str  # the highest version offered (supported_versions wins over legacy)
    complete: bool  # the whole ClientHello was in the captured bytes


class _Cursor:
    """Reads big-endian fields from data[pos:end], refusing to cross end."""

    __slots__ = ("data", "end", "pos")

    def __init__(self, data: bytes, pos: int, end: int) -> None:
        self.data, self.pos, self.end = data, pos, min(end, len(data))

    def left(self) -> int:
        return self.end - self.pos

    def u8(self) -> int | None:
        if self.left() < 1:
            return None
        self.pos += 1
        return self.data[self.pos - 1]

    def u16(self) -> int | None:
        if self.left() < 2:
            return None
        self.pos += 2
        return int(_U16.unpack_from(self.data, self.pos - 2)[0])

    def u24(self) -> int | None:
        if self.left() < 3:
            return None
        self.pos += 3
        return int.from_bytes(self.data[self.pos - 3 : self.pos], "big")

    def skip(self, n: int) -> bool:
        if self.left() < n:
            self.pos = self.end
            return False
        self.pos += n
        return True

    def sub(self, length: int) -> _Cursor:
        """A cursor over the next `length` bytes (possibly fewer if not captured)."""
        child = _Cursor(self.data, self.pos, self.pos + length)
        self.pos = min(self.pos + length, self.end)
        return child


def looks_like_client_hello(payload: bytes) -> bool:
    return (
        len(payload) >= 6
        and payload[0] == RECORD_HANDSHAKE
        and payload[1] == 3
        and payload[2] <= 4
        and payload[5] == HANDSHAKE_CLIENT_HELLO
    )


def parse(payload: bytes) -> ClientHello | None:
    """The ClientHello in payload, or None if payload does not start with one."""
    if not looks_like_client_hello(payload):
        return None
    (record_len,) = _U16.unpack_from(payload, 3)  # looks_like_client_hello checked 6 bytes
    record = _Cursor(payload, 5, 5 + record_len)
    record.u8()  # handshake type, checked above
    hs_len = record.u24()
    if hs_len is None:
        return ClientHello(None, "unknown", complete=False)
    hello = record.sub(hs_len)
    complete = hello.end - hello.pos == hs_len

    legacy = hello.u16()
    version = VERSIONS.get(legacy, f"0x{legacy:04x}") if legacy is not None else "unknown"
    sni: str | None = None
    if not (hello.skip(32) and _skip_vector(hello, 1) and _skip_vector(hello, 2)):
        return ClientHello(None, version, complete=False)
    if not _skip_vector(hello, 1):
        return ClientHello(None, version, complete=False)
    ext_len = hello.u16()
    if ext_len is None:
        return ClientHello(None, version, complete)  # no extensions at all
    extensions = hello.sub(ext_len)
    while extensions.left() >= 4:
        # left() >= 4 guarantees both reads; `or 0` only satisfies the type checker
        ext_type, length = extensions.u16() or 0, extensions.u16() or 0
        body = extensions.sub(length)
        if ext_type == EXT_SERVER_NAME and sni is None:
            sni = _server_name(body)
        elif ext_type == EXT_SUPPORTED_VERSIONS:
            version = _highest_version(body) or version
    return ClientHello(sni, version, complete)


def _skip_vector(c: _Cursor, length_bytes: int) -> bool:
    n = c.u8() if length_bytes == 1 else c.u16()
    return n is not None and c.skip(n)


def _server_name(body: _Cursor) -> str | None:
    list_len = body.u16()
    if list_len is None:
        return None
    names = body.sub(list_len)
    while names.left() >= 3:
        name_type, name_len = names.u8(), names.u16() or 0  # left() >= 3 guarantees both
        if names.left() < name_len:
            return None  # cut off: do not report half a name
        raw = names.data[names.pos : names.pos + name_len]
        names.skip(name_len)
        if name_type == NAME_TYPE_HOST and 0 < name_len <= MAX_SNI:
            return raw.decode("ascii", errors="backslashreplace")
    return None


def _highest_version(body: _Cursor) -> str | None:
    n = body.u8()
    if n is None:
        return None
    versions = body.sub(n)
    best = -1
    while versions.left() >= 2:
        v = versions.u16() or 0
        if v in VERSIONS:  # ignores GREASE values (RFC 8701)
            best = max(best, v)
    return VERSIONS[best] if best >= 0 else None
