from pathlib import Path
from typing import Any

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetscope import frame
from packetscope.decode import LINK_ETHERNET, decode
from packetscope.extract import Events, clean, extract, mask_user
from tests import captures


def run(pkts: list[Any]) -> Events:
    events = Events()
    for i, pkt in enumerate(pkts):
        data = bytes(pkt)
        extract(i, 0, decode(LINK_ETHERNET, data), data, events)
    return events


def udp(sport: int, dport: int, data: bytes) -> Any:
    return (
        captures.eth()
        / IP(src=captures.CLIENT, dst=captures.RESOLVER)
        / UDP(sport=sport, dport=dport)
        / Raw(data)
    )


# --- text safety and masking -----------------------------------------------------------


def test_clean_escapes_control_characters() -> None:
    assert clean("a\x1b[31mb\r\nc\x7f\x9b") == "a\\x1b[31mb\\x0d\\x0ac\\x7f\\x9b"


def test_clean_caps_length() -> None:
    assert clean("x" * 300, 10) == "xxxxxxx..."


@pytest.mark.parametrize(
    ("user", "masked"), [("administrator", "ad***"), ("ab", "***"), ("", "***")]
)
def test_mask_user(user: str, masked: str) -> None:
    assert mask_user(user) == masked


# --- DNS ---------------------------------------------------------------------------------


def test_dns_from_the_mixed_capture() -> None:
    events = Events()
    packets, _ = frame.build(
        Path(__file__).parent.parent / "testdata" / "mixed.pcap", events=events
    )
    assert [(e.qname, e.qtype, e.response, e.rcode) for e in events.dns] == [
        ("www.example.test", "A", False, 0),
        ("www.example.test", "A", True, 0),
        ("missing.example.test", "A", False, 0),
        ("missing.example.test", "A", True, 3),
        ("www.example.test", "AAAA", False, 0),
    ]
    assert events.dns[1].answer_addresses == (captures.WEB,)
    assert events.dns[1].at.index == 1
    assert list(packets["app"].iloc[:5]) == ["dns"] * 5


def test_dns_over_tcp() -> None:
    (event,) = run(captures.dns_over_tcp()).dns
    assert (event.transport, event.qname, event.qtype) == ("tcp", "big.example.test", "TXT")


def test_dns_names_are_lowercased_and_cleaned() -> None:
    msg = DNS(id=1, qd=DNSQR(qname=b"WWW.Ex\x1bample.TEST."))
    (event,) = run([udp(5000, 53, bytes(msg))]).dns
    assert event.qname == "www.ex\\x1bample.test"


def test_mdns_answers() -> None:
    msg = DNS(qr=1, qd=[], an=DNSRR(rrname="printer.local", rdata="192.0.2.77"))  # no default qd
    (event,) = run([udp(5353, 5353, bytes(msg))]).dns
    assert event.answer_addresses == ("192.0.2.77",)
    assert event.qname is None  # an unsolicited answer has no question


@pytest.mark.parametrize("data", [b"\x00" * 5, b"\x12\x34\x01"])
def test_too_short_for_dns_is_counted(data: bytes) -> None:
    events = run([udp(5000, 53, data)])
    assert (events.dns, events.dns_errors) == ([], 1)


def test_dns_compression_loop_does_not_hang() -> None:
    loop = bytes.fromhex("123401000001000000000000") + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    events = run([udp(5000, 53, loop)])
    assert len(events.dns) + events.dns_errors == 1


# --- HTTP --------------------------------------------------------------------------------


def test_http_request_from_the_mixed_capture() -> None:
    (request,) = run(captures.mixed()).http
    assert (request.method, request.host, request.path, request.user_agent) == (
        "GET",
        "www.example.test",
        "/index.html",
        "test",
    )
    assert (request.auth_scheme, request.credential, request.secret_fields) == (None, None, ())


def test_http_credentials_are_masked() -> None:
    get, post = run(captures.http_login()).http
    assert get.at.dport == 8081  # found by content, not by port
    assert get.path == "/admin"  # query string dropped...
    assert get.secret_fields == ("token",)  # ...but the secret's name is kept
    assert (get.auth_scheme, get.credential) == ("Basic", "ad***:****")
    assert post.method == "POST"
    assert post.secret_fields == ("password",)
    for request in (get, post):
        assert "hunter2" not in repr(request)
        assert "administrator" not in repr(request)
        assert "abc" not in repr(request)


@pytest.mark.parametrize(
    ("header", "scheme", "credential"),
    [
        (b"Bearer eyJhbGciOi.secret.sig", "Bearer", "****"),
        (b"Basic !!!notbase64", "Basic", "(undecodable)"),
        (b"Basic " + __import__("base64").b64encode(b"\xff\xfe:x"), "Basic", "(undecodable)"),
    ],
)
def test_other_authorization_values(header: bytes, scheme: str, credential: str) -> None:
    data = b"GET / HTTP/1.1\r\nAuthorization: " + header + b"\r\n\r\n"
    (request,) = run([captures.tcp(captures.CLIENT, 1, captures.WEB, 80, "PA", 0, data)]).http
    assert (request.auth_scheme, request.credential) == (scheme, credential)


@pytest.mark.parametrize(
    "data",
    [
        b"GET / HTTP/2.0\r\n\r\n",
        b"GET /\r\n\r\n",
        b"FETCH / HTTP/1.1\r\n\r\n",
        b"GETX / HTTP/1.1\r\n",
        b"HTTP/1.1 200 OK\r\n\r\n",
    ],
)
def test_not_http_requests(data: bytes) -> None:
    assert run([captures.tcp(captures.CLIENT, 1, captures.WEB, 80, "PA", 0, data)]).http == []


def test_hostile_http_fields_are_cleaned() -> None:
    data = (
        b"GET /\x1b]0;pwned\x07 HTTP/1.1\r\nHost: [red]x\x1b[2J\r\nUser-Agent: "
        + b"A" * 1000
        + b"\r\n\r\n"
    )
    (request,) = run([captures.tcp(captures.CLIENT, 1, captures.WEB, 80, "PA", 0, data)]).http
    assert request.path == "/\\x1b]0;pwned\\x07"
    assert request.host == "[red]x\\x1b[2J"  # markup is escaped by the display layer
    assert request.user_agent is not None
    assert len(request.user_agent) == 256


# --- TLS ---------------------------------------------------------------------------------


def test_tls_hello_from_the_mixed_capture() -> None:
    (hello,) = run(captures.mixed()).tls
    assert (hello.sni, hello.version, hello.complete, hello.at.dport) == (
        "www.example.test",
        "TLS 1.2",
        True,
        443,
    )


def test_tls_on_an_unusual_port_is_found_by_content() -> None:
    data = captures.client_hello("odd.example.test")
    (hello,) = run([captures.tcp(captures.CLIENT, 1, captures.WEB, 8444, "PA", 0, data)]).tls
    assert hello.sni == "odd.example.test"


# --- FTP ---------------------------------------------------------------------------------


def test_ftp_commands_are_masked() -> None:
    commands = run(captures.ftp_login()).ftp
    assert [(c.command, c.argument) for c in commands] == [
        ("USER", "ad***"),
        ("PASS", "****"),
        ("RETR", "report.pdf"),
    ]
    assert "hunter2" not in repr(commands)


def test_ftp_server_replies_are_not_commands() -> None:
    reply = captures.tcp(captures.WEB, 21, captures.CLIENT, 41000, "PA", 0, b"220 ready\r\n")
    assert run([reply]).ftp == []


# --- what extract ignores ------------------------------------------------------------------


def test_packets_without_payload_or_ports() -> None:
    syn = captures.tcp(captures.CLIENT, 1, captures.WEB, 80, "S", 0)
    ping = captures.mixed()[-2]
    other_udp = (
        captures.eth()
        / IP(src=captures.CLIENT, dst=captures.WEB)
        / UDP(sport=40000, dport=9)
        / Raw(b"x")  # Scapy defaults sport to 53
    )
    events = run(
        [syn, ping, other_udp, captures.eth() / IP() / TCP(sport=40001, dport=22) / Raw(b"SSH-2.0")]
    )
    assert events == Events()


def test_frame_app_column(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    wrpcap(str(path), [*captures.ftp_login(), *captures.http_login(), *captures.dns_over_tcp()])
    packets, _ = frame.build(path)
    assert packets["app"].value_counts().to_dict() == {"ftp": 3, "http": 2, "dns": 1}
