import random
import struct

import pytest

from packetscope import tlshello
from packetscope.tlshello import ClientHello, parse
from tests.captures import client_hello


def ext(ext_type: int, body: bytes) -> bytes:
    return struct.pack("!HH", ext_type, len(body)) + body


def sni_ext(*names: tuple[int, bytes]) -> bytes:
    entries = b"".join(bytes([t]) + struct.pack("!H", len(n)) + n for t, n in names)
    return ext(0, struct.pack("!H", len(entries)) + entries)


def versions_ext(*versions: int) -> bytes:
    body = b"".join(struct.pack("!H", v) for v in versions)
    return ext(43, bytes([len(body)]) + body)


def hello(extensions: bytes, session_id: bytes = b"", legacy: int = 0x0303) -> bytes:
    body = (
        struct.pack("!H", legacy)
        + bytes(32)
        + bytes([len(session_id)])
        + session_id
        + b"\x00\x04\x13\x01\x13\x02"
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def test_fixture_hello() -> None:
    assert parse(client_hello("www.example.test")) == ClientHello(
        "www.example.test", "TLS 1.2", complete=True
    )


def test_tls13_supported_versions_wins_and_grease_is_ignored() -> None:
    data = hello(versions_ext(0x0A0A, 0x0304, 0x0303) + sni_ext((0, b"a.test")))
    assert parse(data) == ClientHello("a.test", "TLS 1.3", complete=True)


def test_sni_after_other_extensions_and_with_session_id() -> None:
    data = hello(
        ext(10, b"\x00\x02\x00\x1d") + ext(16, b"\x00\x03\x02h2") + sni_ext((0, b"b.test")),
        b"\x01" * 32,
    )
    hello_ = parse(data)
    assert hello_ is not None
    assert hello_.sni == "b.test"


def test_no_extensions_at_all() -> None:
    data = hello(b"")[:-2]  # drop the empty extensions length too: SSL 3.0 style
    data = data[:3] + struct.pack("!H", len(data) - 5) + data[5:]
    data = data[:6] + struct.pack("!I", len(data) - 9)[1:] + data[9:]
    assert parse(data) == ClientHello(None, "TLS 1.2", complete=True)


def test_non_host_name_types_are_skipped() -> None:
    assert parse(hello(sni_ext((1, b"other"), (0, b"c.test")))) == ClientHello(
        "c.test", "TLS 1.2", complete=True
    )


@pytest.mark.parametrize(
    "payload",
    [
        b"",
        b"GET / HTTP/1.1\r\n",
        b"\x16\x03\x01\x00\x05\x02\x00\x00\x01\x00",  # ServerHello, not ClientHello
        b"\x17\x03\x03\x00\x10" + bytes(16),  # application data
        b"\x16\x02\x00\x00\x05\x01",  # SSL 2-looking version
    ],
)
def test_not_a_client_hello(payload: bytes) -> None:
    assert parse(payload) is None


def test_cut_before_the_name_gives_no_name() -> None:
    full = hello(ext(10, bytes(200)) + sni_ext((0, b"late.test")))
    cut = parse(full[:150])
    assert cut == ClientHello(None, "TLS 1.2", complete=False)


def test_half_a_name_is_not_reported() -> None:
    full = hello(sni_ext((0, b"truncated-name.test")))
    assert parse(full[:-5]) == ClientHello(None, "TLS 1.2", complete=False)


def test_lying_lengths_stay_inside_the_buffer() -> None:
    # An SNI list that claims more bytes than its extension holds.
    body = struct.pack("!H", 500) + b"\x00" + struct.pack("!H", 6) + b"d.test"
    assert parse(hello(ext(0, body))) == ClientHello("d.test", "TLS 1.2", complete=True)
    # An extension that claims more bytes than the hello has: the name is past the end.
    bad = ext(10, b"")[:2] + struct.pack("!H", 60000) + sni_ext((0, b"e.test"))
    assert parse(hello(bad)) is not None
    # An over-long name (DNS names are at most 253 characters).
    assert parse(hello(sni_ext((0, b"x" * 300)))) == ClientHello(None, "TLS 1.2", complete=True)


def test_control_bytes_in_the_name_are_returned_for_extract_to_clean() -> None:
    parsed = parse(hello(sni_ext((0, b"evil\x1b[31m.test"))))
    assert parsed is not None
    assert parsed.sni == "evil\x1b[31m.test"  # extract.clean() escapes it before storage


def test_every_prefix_and_random_corruption_never_raises() -> None:
    samples = [
        client_hello("www.example.test"),
        hello(versions_ext(0x0304) + sni_ext((0, b"a.test"))),
        hello(ext(10, bytes(50)) + sni_ext((1, b"x"), (0, b"b.test")), b"\x07" * 32),
    ]
    for data in samples:
        for cut in range(len(data) + 1):
            result = parse(data[:cut])
            assert result is None or isinstance(result, ClientHello)
    rng = random.Random(8446)  # noqa: S311 - fuzzing, not cryptography
    for _ in range(20_000):
        corrupt = bytearray(rng.choice(samples))
        for _ in range(rng.randint(1, 6)):
            corrupt[rng.randrange(5, len(corrupt))] = rng.randrange(256)
        result = parse(bytes(corrupt))
        if result is not None and result.sni is not None:
            assert len(result.sni) <= tlshello.MAX_SNI * 4  # backslash escapes at most x4
