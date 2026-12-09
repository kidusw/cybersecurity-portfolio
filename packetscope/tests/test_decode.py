"""decode.py against Scapy's dissection, and against hostile bytes.

Scapy is the reference: for every packet in the corpus, the hand-written
decoder must agree with Scapy on addresses, protocol, ports, flags, TTL and
payload. Then every prefix of every corpus packet, and seeded random
corruptions, must decode without raising.
"""

import random
from typing import Any

import pytest
from scapy.layers.inet import ICMP, IP, TCP, UDP, IPOption_RR
from scapy.layers.inet6 import (
    ICMPv6EchoRequest,
    IPv6,
    IPv6ExtHdrDestOpt,
    IPv6ExtHdrFragment,
    IPv6ExtHdrHopByHop,
    IPv6ExtHdrRouting,
)
from scapy.layers.l2 import ARP, Dot1AD, Dot1Q, Ether
from scapy.packet import Padding, Raw

from packetscope import decode as dec
from packetscope.decode import LINK_ETHERNET, Decoded, decode, payload
from tests import captures

V4 = IP(src="192.0.2.1", dst="198.51.100.2", ttl=57)
V6 = IPv6(src="2001:db8::1", dst="2001:db8:ffff::2", hlim=33)


def corpus() -> list[Any]:
    e = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    return [
        *captures.mixed(),
        e / V4 / TCP(sport=1, dport=65535, flags="FSRPAUECN") / Raw(b"x" * 10),
        e / V4 / TCP(sport=5, dport=6, options=[("MSS", 1460), ("SAckOK", b""), ("NOP", None)]),
        e / V4 / UDP(sport=7, dport=8),  # short: Ethernet pads it to 60 bytes
        e / IP(src="192.0.2.1", dst="192.0.2.2", options=[IPOption_RR()]) / UDP() / Raw(b"opt"),
        e / Dot1Q(vlan=42) / V4 / TCP(dport=443),
        e / Dot1AD(vlan=7) / Dot1Q(vlan=8) / V4 / UDP(dport=53) / Raw(b"q"),
        e / V4 / ICMP(type=3, code=3) / Raw(bytes(V4 / UDP())),
        e / V6 / TCP(sport=9, dport=10, flags="SA"),
        e / V6 / IPv6ExtHdrHopByHop() / IPv6ExtHdrDestOpt() / UDP(sport=11, dport=12) / Raw(b"ext"),
        e / V6 / IPv6ExtHdrRouting() / TCP(dport=13),
        e / V6 / IPv6ExtHdrFragment(offset=0, m=1) / UDP(sport=14, dport=15) / Raw(b"frag0"),
        e / V6 / ICMPv6EchoRequest(),
        e / ARP(psrc="192.0.2.1", pdst="192.0.2.2"),
    ]


def scapy_payload(pkt: Any, layer: Any) -> bytes:
    data = bytes(pkt[layer].payload)
    if Padding in pkt:
        data = data[: len(data) - len(pkt[Padding].load)]
    return data


def check_against_scapy(pkt: Any) -> None:
    wire = bytes(pkt)
    parsed = Ether(wire)  # Scapy's own reading of the same bytes
    d = decode(LINK_ETHERNET, wire)
    assert d.malformed is None, parsed.summary()
    assert d.src_mac == parsed.src
    assert d.dst_mac == parsed.dst
    if Dot1Q in parsed or Dot1AD in parsed:
        outer = parsed[Dot1AD] if Dot1AD in parsed else parsed[Dot1Q]
        assert d.vlan == outer.vlan
    ip = parsed.getlayer(IP) or parsed.getlayer(IPv6)
    if ip is None:
        assert d.ip_version is None
        assert d.proto == "arp"
        return
    assert d.ip_version == ip.version
    assert (d.src, d.dst) == (ip.src, ip.dst)
    assert d.ttl == (ip.ttl if IP in parsed else ip.hlim)
    inner_ip_in_icmp = ICMP in parsed and parsed[ICMP].type == 3
    if TCP in parsed and not inner_ip_in_icmp:
        assert d.proto == "tcp"
        assert (d.sport, d.dport) == (parsed[TCP].sport, parsed[TCP].dport)
        assert d.tcp_flags == str(parsed[TCP].flags)
        assert payload(d, wire) == scapy_payload(parsed, TCP)
    elif UDP in parsed and not inner_ip_in_icmp:
        assert d.proto == "udp"
        assert (d.sport, d.dport) == (parsed[UDP].sport, parsed[UDP].dport)
        assert payload(d, wire) == scapy_payload(parsed, UDP)
    elif ICMP in parsed:
        assert d.proto == "icmp"
        assert (d.icmp_type, d.icmp_code) == (parsed[ICMP].type, parsed[ICMP].code)
        assert d.sport is None
    else:
        assert d.proto == "icmpv6"
        assert d.icmp_type == 128


@pytest.mark.parametrize("index", range(len(corpus())))
def test_matches_scapy(index: int) -> None:
    check_against_scapy(corpus()[index])


def test_ethernet_padding_is_not_payload() -> None:
    wire = bytes(captures.eth() / V4 / UDP(sport=7, dport=8))
    assert len(wire) < 60  # Scapy does not pad when building; a NIC would
    padded = wire + bytes(60 - len(wire))
    d = decode(LINK_ETHERNET, padded)
    assert d.payload_len == 0


def test_snap_length_cut_is_not_malformed() -> None:
    wire = bytes(captures.eth() / V4 / TCP(dport=80) / Raw(b"A" * 500))
    d = decode(LINK_ETHERNET, wire[:96])  # tcpdump -s 96
    assert d.malformed is None
    assert d.dport == 80
    assert d.payload_len == 96 - 14 - 20 - 20


def test_tso_zero_total_length() -> None:
    wire = bytearray(bytes(captures.eth() / V4 / TCP(dport=80) / Raw(b"data")))
    wire[16:18] = b"\x00\x00"  # IPv4 total length as captured on a host with TSO
    d = decode(LINK_ETHERNET, bytes(wire))
    assert d.malformed is None
    assert payload(d, bytes(wire)) == b"data"


def test_ipv4_fragment_has_no_ports() -> None:
    wire = bytes(captures.eth() / IP(src="192.0.2.1", dst="192.0.2.2", frag=185) / Raw(b"rest"))
    d = decode(LINK_ETHERNET, wire)
    assert d.fragment
    assert d.proto == "ip-0"
    wire = bytes(
        captures.eth() / IP(src="192.0.2.1", dst="192.0.2.2", frag=185, proto=17) / Raw(b"x")
    )
    d = decode(LINK_ETHERNET, wire)
    assert (d.fragment, d.proto, d.sport) == (True, "udp", None)


def test_ipv6_later_fragment_has_no_ports() -> None:
    wire = bytes(captures.eth() / V6 / IPv6ExtHdrFragment(offset=10, nh=17) / Raw(b"tail"))
    d = decode(LINK_ETHERNET, wire)
    assert (d.fragment, d.proto, d.sport) == (True, "udp", None)


@pytest.mark.parametrize(
    ("wire", "reason"),
    [
        (b"\x00" * 13, "ethernet header cut short"),
        (bytes(captures.eth(type=0x8100)) + b"\x00", "vlan tag cut short"),
        (bytes(captures.eth(type=0x0800)) + b"\x45\x00\xff", "ipv4 header cut short"),
        (
            bytes(captures.eth(type=0x0800)) + b"\x60" + bytes(39),
            "ip version 6 where 4 was announced",
        ),
        (bytes(captures.eth() / IP(ihl=4) / UDP()), "ipv4 header length below 20"),
        (bytes(captures.eth() / IP(len=10) / UDP()), "ipv4 total length below header length"),
        (bytes(captures.eth() / IP(ihl=15) / UDP()), "ipv4 options cut short"),
        (bytes(captures.eth() / IP(proto=6) / Raw(b"\x00" * 10)), "tcp header cut short"),
        (bytes(captures.eth() / IP() / TCP(dataofs=3)), "tcp header length below 20"),
        (bytes(captures.eth() / IP() / TCP(dataofs=15)), "tcp options cut short"),
        (bytes(captures.eth() / IP(proto=17) / Raw(b"\x00" * 4)), "udp header cut short"),
        (bytes(captures.eth() / IP(proto=1) / Raw(b"\x00")), "icmp header cut short"),
        (bytes(captures.eth(type=0x86DD)) + b"`" + bytes(20), "ipv6 header cut short"),
        (
            bytes(captures.eth(type=0x86DD)) + b"\x20" + bytes(39),
            "ip version 2 where 6 was announced",
        ),
    ],
)
def test_malformed_reasons(wire: bytes, reason: str) -> None:
    d = decode(LINK_ETHERNET, wire)
    assert d.malformed == reason


def test_ipv6_extension_header_loop_is_bounded() -> None:
    hops = IPv6ExtHdrDestOpt()
    for _ in range(dec.MAX_IPV6_EXT + 2):
        hops = IPv6ExtHdrDestOpt() / hops
    d = decode(LINK_ETHERNET, bytes(captures.eth() / V6 / hops / UDP()))
    assert d.malformed == "too many ipv6 extension headers"


def test_ipv6_extension_length_past_the_end() -> None:
    wire = bytes(captures.eth() / V6 / IPv6ExtHdrDestOpt(len=200) / UDP())
    d = decode(LINK_ETHERNET, wire)
    assert d.malformed == "ipv6 extension header cut short"


def test_non_ip_ethertypes_are_named_not_malformed() -> None:
    d = decode(LINK_ETHERNET, bytes(captures.eth(type=0x88CC) / Raw(b"lldp")))
    assert (d.proto, d.malformed, d.ip_version) == ("eth-0x88cc", None, None)


def test_unknown_ip_protocol() -> None:
    d = decode(LINK_ETHERNET, bytes(captures.eth() / IP(proto=47) / Raw(b"gre")))
    assert (d.proto, d.sport, d.malformed) == ("ip-47", None, None)


@pytest.mark.parametrize("big_endian", [False, True])
def test_bsd_loopback_either_byte_order(big_endian: bool) -> None:
    family = (2).to_bytes(4, "big" if big_endian else "little")
    d = decode(dec.LINK_NULL, family + bytes(V4 / UDP(dport=9)))
    assert (d.src, d.proto, d.dport) == ("192.0.2.1", "udp", 9)
    d = decode(dec.LINK_NULL, (30).to_bytes(4, "little") + bytes(V6 / UDP(dport=9)))
    assert (d.ip_version, d.dport) == (6, 9)
    assert decode(dec.LINK_NULL, b"\x07\x00\x00\x00").proto == "null-af-7"


def test_payload_of_a_packet_without_transport() -> None:
    assert payload(Decoded(), b"anything") == b""


# --- hostile bytes -------------------------------------------------------------------------

LINK_TYPES = [
    dec.LINK_ETHERNET,
    dec.LINK_RAW,
    dec.LINK_LINUX_SLL,
    dec.LINK_LINUX_SLL2,
    dec.LINK_NULL,
]


def assert_sane(d: Decoded, wire: bytes) -> None:
    if d.payload_offset is not None:
        assert 0 <= d.payload_offset <= len(wire) or d.payload_len == 0
        assert len(payload(d, wire)) == d.payload_len
    for port in (d.sport, d.dport):
        assert port is None or 0 <= port <= 0xFFFF


def test_every_prefix_decodes_without_raising() -> None:
    for pkt in corpus():
        wire = bytes(pkt)
        for cut in range(len(wire) + 1):
            for linktype in LINK_TYPES:
                assert_sane(decode(linktype, wire[:cut]), wire[:cut])


def test_random_corruption_decodes_without_raising() -> None:
    rng = random.Random(1337)  # noqa: S311 - fuzzing, not cryptography
    wires = [bytes(p) for p in corpus()]
    for _ in range(20_000):
        wire = bytearray(rng.choice(wires))
        for _ in range(rng.randint(1, 8)):
            wire[rng.randrange(len(wire))] = rng.randrange(256)
        data = bytes(wire[: rng.randint(0, len(wire))])
        assert_sane(decode(rng.choice(LINK_TYPES), data), data)
