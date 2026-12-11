"""Builders for test captures.

Everything is deterministic (fixed addresses, MACs and timestamps) so that
testdata/make_testdata.py writes byte-identical files every time and tests
can check the committed fixtures are current. Addresses come from the
documentation ranges (RFC 5737 / RFC 3849), so no real host appears.
"""

from __future__ import annotations

import base64
import hashlib
import struct
from datetime import UTC, datetime
from typing import Any

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import Ether
from scapy.packet import Raw

T0 = datetime(2026, 1, 15, 10, 0, 0, tzinfo=UTC).timestamp()

CLIENT = "192.0.2.10"
CLIENT6 = "2001:db8::10"
RESOLVER = "192.0.2.53"
RESOLVER6 = "2001:db8::53"
WEB = "198.51.100.20"
CLIENT_MAC = "02:00:00:00:00:10"
GATEWAY_MAC = "02:00:00:00:00:01"


def eth(outbound: bool = True, **fields: Any) -> Any:
    """An Ethernet header with fixed MACs (Scapy would otherwise look up this host's)."""
    if outbound:
        return Ether(src=CLIENT_MAC, dst=GATEWAY_MAC, **fields)
    return Ether(src=GATEWAY_MAC, dst=CLIENT_MAC, **fields)


def at(pkt: Any, seconds: float) -> Any:
    pkt.time = T0 + seconds
    return pkt


def client_hello(sni: str) -> bytes:
    """A minimal, well-formed TLS 1.2 ClientHello record carrying one SNI name."""
    name = sni.encode()
    server_name = b"\x00" + struct.pack("!H", len(name)) + name
    sni_ext = (
        struct.pack("!HH", 0x0000, len(server_name) + 2)
        + struct.pack("!H", len(server_name))
        + server_name
    )
    extensions = struct.pack("!H", len(sni_ext)) + sni_ext
    body = (
        b"\x03\x03"  # client_version TLS 1.2
        + bytes(32)  # random
        + b"\x00"  # session id length
        + b"\x00\x02\x13\x01"  # one cipher suite: TLS_AES_128_GCM_SHA256
        + b"\x01\x00"  # one compression method: null
        + extensions
    )
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def tcp_session(start: float, sport: int, dport: int, request: bytes, response: bytes) -> list[Any]:
    """Handshake, one request, one response, FIN from both sides."""
    c, s = (CLIENT, sport), (WEB, dport)

    def out(flags: str, seq: int, ack: int, payload: bytes = b"") -> Any:
        pkt = (
            eth()
            / IP(src=c[0], dst=s[0])
            / TCP(sport=c[1], dport=s[1], flags=flags, seq=seq, ack=ack)
        )
        return pkt / Raw(payload) if payload else pkt

    def back(flags: str, seq: int, ack: int, payload: bytes = b"") -> Any:
        pkt = (
            eth(False)
            / IP(src=s[0], dst=c[0])
            / TCP(sport=s[1], dport=c[1], flags=flags, seq=seq, ack=ack)
        )
        return pkt / Raw(payload) if payload else pkt

    cs, ss = 1000, 5000
    pkts = [
        out("S", cs, 0),
        back("SA", ss, cs + 1),
        out("A", cs + 1, ss + 1),
        out("PA", cs + 1, ss + 1, request),
        back("PA", ss + 1, cs + 1 + len(request), response),
        out("FA", cs + 1 + len(request), ss + 1 + len(response)),
        back("FA", ss + 1 + len(response), cs + 2 + len(request)),
        out("A", cs + 2 + len(request), ss + 2 + len(response)),
    ]
    return [at(p, start + i * 0.01) for i, p in enumerate(pkts)]


def mixed() -> list[Any]:
    """A short, ordinary browsing session: DNS, HTTP, TLS, ICMP and IPv6 DNS."""
    query = (
        eth()
        / IP(src=CLIENT, dst=RESOLVER)
        / UDP(sport=53001, dport=53)
        / DNS(id=0x1234, rd=1, qd=DNSQR(qname="www.example.test"))
    )
    answer = (
        eth(False)
        / IP(src=RESOLVER, dst=CLIENT)
        / UDP(sport=53, dport=53001)
        / DNS(
            id=0x1234,
            qr=1,
            rd=1,
            ra=1,
            qd=DNSQR(qname="www.example.test"),
            an=DNSRR(rrname="www.example.test", type="A", ttl=300, rdata=WEB),
        )
    )
    nxdomain = (
        eth(False)
        / IP(src=RESOLVER, dst=CLIENT)
        / UDP(sport=53, dport=53002)
        / DNS(id=0x1235, qr=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname="missing.example.test"))
    )
    query2 = (
        eth()
        / IP(src=CLIENT, dst=RESOLVER)
        / UDP(sport=53002, dport=53)
        / DNS(id=0x1235, rd=1, qd=DNSQR(qname="missing.example.test"))
    )
    query6 = (
        Ether(src=CLIENT_MAC, dst=GATEWAY_MAC)
        / IPv6(src=CLIENT6, dst=RESOLVER6)
        / UDP(sport=53003, dport=53)
        / DNS(id=0x1236, rd=1, qd=DNSQR(qname="www.example.test", qtype="AAAA"))
    )
    ping = eth() / IP(src=CLIENT, dst=WEB) / ICMP(type=8, id=1, seq=1)
    pong = eth(False) / IP(src=WEB, dst=CLIENT) / ICMP(type=0, id=1, seq=1)
    http = tcp_session(
        1.0,
        40001,
        80,
        b"GET /index.html HTTP/1.1\r\nHost: www.example.test\r\nUser-Agent: test\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
    )
    tls = tcp_session(2.0, 40002, 443, client_hello("www.example.test"), b"\x16\x03\x03\x00\x00")
    return [
        at(query, 0.0),
        at(answer, 0.02),
        at(query2, 0.1),
        at(nxdomain, 0.12),
        at(query6, 0.2),
        *http,
        *tls,
        at(ping, 3.0),
        at(pong, 3.001),
    ]


def malformed_ip() -> Any:
    """An Ethernet frame that announces IPv4 but carries three bytes of junk."""
    frame = Ether(src=CLIENT_MAC, dst=GATEWAY_MAC, type=0x0800) / Raw(b"\x45\x00\xff")
    return at(Ether(bytes(frame)), 5.0)


def tcp(src: str, sport: int, dst: str, dport: int, flags: str, t: float, data: bytes = b"") -> Any:
    """One TCP packet with fixed MACs, optionally carrying data."""
    pkt = eth() / IP(src=src, dst=dst) / TCP(sport=sport, dport=dport, flags=flags)
    return at(pkt / Raw(data) if data else pkt, t)


SCANNER = "192.0.2.66"


def connect_scan(
    target: str = WEB,
    open_ports: tuple[int, ...] = (22, 80),
    closed_ports: tuple[int, ...] = (23, 25),
    filtered_ports: tuple[int, ...] = (135,),
    start: float = 0.0,
) -> list[Any]:
    """A TCP connect scan like NetRecon's: open ports complete the handshake and are
    reset by the scanner, closed ports answer RST, filtered ports never answer."""
    pkts: list[Any] = []
    t = start
    for i, port in enumerate(sorted((*open_ports, *closed_ports, *filtered_ports))):
        sport = 50000 + i
        t += 0.01
        pkts.append(tcp(SCANNER, sport, target, port, "S", t))
        if port in open_ports:
            pkts.append(tcp(target, port, SCANNER, sport, "SA", t + 0.001))
            pkts.append(tcp(SCANNER, sport, target, port, "A", t + 0.002))
            pkts.append(tcp(SCANNER, sport, target, port, "RA", t + 0.003))
        elif port in closed_ports:
            pkts.append(tcp(target, port, SCANNER, sport, "RA", t + 0.001))
        else:
            pkts.append(tcp(SCANNER, sport, target, port, "S", t + 1.0))  # retransmission
    return pkts


def ftp_login(start: float = 0.0) -> list[Any]:
    c, s = (CLIENT, 41000), (WEB, 21)
    return [
        tcp(*c, *s, "S", start),
        tcp(*s, *c, "SA", start + 0.01),
        tcp(*c, *s, "A", start + 0.02),
        tcp(*s, *c, "PA", start + 0.03, b"220 FTP ready\r\n"),
        tcp(*c, *s, "PA", start + 0.04, b"USER admin\r\n"),
        tcp(*s, *c, "PA", start + 0.05, b"331 Password required\r\n"),
        tcp(*c, *s, "PA", start + 0.06, b"PASS hunter2\r\n"),
        tcp(*s, *c, "PA", start + 0.07, b"230 Logged in\r\n"),
        tcp(*c, *s, "PA", start + 0.08, b"RETR report.pdf\r\n"),
    ]


def http_login(start: float = 0.0) -> list[Any]:
    basic = b"Authorization: Basic YWRtaW5pc3RyYXRvcjpodW50ZXIy\r\n"  # administrator:hunter2
    get = (
        b"GET /admin?token=abc&page=2 HTTP/1.1\r\nHost: intranet.example.test\r\n" + basic + b"\r\n"
    )
    form = b"username=alice&password=hunter2&remember=1"
    post = (
        b"POST /login HTTP/1.1\r\nHost: intranet.example.test\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n"
        b"Content-Length: " + str(len(form)).encode() + b"\r\n\r\n" + form
    )
    return [
        tcp(CLIENT, 42000, WEB, 8081, "PA", start, get),
        tcp(CLIENT, 42001, WEB, 80, "PA", start + 1, post),
    ]


def dns_over_tcp(start: float = 0.0) -> list[Any]:
    msg = bytes(DNS(id=7, rd=1, qd=DNSQR(qname="big.example.test", qtype="TXT")))
    return [tcp(CLIENT, 43000, RESOLVER, 53, "PA", start, len(msg).to_bytes(2, "big") + msg)]


def dns_query(
    client: str, name: str, t: float, qid: int, qtype: str = "A", sport: int = 53100
) -> Any:
    pkt = (
        eth()
        / IP(src=client, dst=RESOLVER)
        / UDP(sport=sport, dport=53)
        / DNS(id=qid, rd=1, qd=DNSQR(qname=name, qtype=qtype))
    )
    return at(pkt, t)


def dns_answer(
    client: str, name: str, t: float, qid: int, rcode: int = 0, qtype: str = "A", sport: int = 53100
) -> Any:
    answer = [DNSRR(rrname=name, type="A", rdata=WEB)] if rcode == 0 and qtype == "A" else []
    pkt = (
        eth(False)
        / IP(src=RESOLVER, dst=client)
        / UDP(sport=53, dport=sport)
        / DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=DNSQR(qname=name, qtype=qtype), an=answer)
    )
    return at(pkt, t)


def dns_lookups(
    client: str,
    names: list[str],
    start: float = 0.0,
    gap: float = 1.0,
    rcode: int = 0,
    qtype: str = "A",
) -> list[Any]:
    """A query and its answer for each name, `gap` seconds apart."""
    pkts = []
    for i, name in enumerate(names):
        t = start + i * gap
        qid = (hash_name(name) + i) & 0xFFFF
        pkts.append(dns_query(client, name, t, qid, qtype))
        pkts.append(dns_answer(client, name, t + 0.01, qid, rcode, qtype))
    return pkts


def hash_name(name: str) -> int:
    """A stable small number from a name (Python's hash() is salted per process)."""
    return int.from_bytes(hashlib.sha256(name.encode()).digest()[:2], "big")


def tunnel_names(n: int, parent: str = "t.example-c2.test", label_len: int = 50) -> list[str]:
    """Names that carry data the way DNS tunnels do: base32 chunks under one domain."""
    names = []
    for i in range(n):
        chunk = base64.b32encode(hashlib.sha256(f"secret-{i}".encode()).digest()).decode()
        names.append(f"{chunk[:label_len].lower().rstrip('=')}.{i}.{parent}")
    return names


def dga_names(n: int, tld: str = "xyz") -> list[str]:
    """Generated names like a DGA's: random letters, each its own domain."""
    names = []
    for i in range(n):
        digest = hashlib.sha256(f"dga-{i}".encode()).digest()
        letters = "".join(chr(ord("a") + b % 26) for b in digest[:14])
        names.append(f"{letters}.{tld}")
    return names


def browsing_names() -> list[str]:
    return [
        "www.example.test",
        "static.example.test",
        "mail.example.org",
        "login.example.co.uk",
        "cdn.example.net",
        "api.example.com",
        "www.example.org",
        "d1a2b3c4d5e6f7g8h9.cloudfront.net",  # random-looking, but a hosting suffix
        "10.2.0.192.in-addr.arpa",
    ]
