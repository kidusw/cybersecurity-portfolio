"""Decode link, network and transport headers from raw packet bytes.

This replaces Scapy's dissection for the headers every packet has, because
building Scapy packet objects costs about 200 microseconds a packet
(docs/PLAN.md, Limits). It uses only the standard library.

Captures are untrusted input, so every read is bounds-checked: a header that
does not fit in the captured bytes, or whose length fields lie, stops
decoding at that layer and sets `malformed` with a short reason. Nothing in
here raises on bad bytes; `decode` returns whatever it could read.

A packet is "truncated by the snap length" when the capture saved fewer bytes
than were on the wire (`tcpdump -s 96`). That is normal, not malformed: the
headers still decode, only the payload is cut short.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass

# pcap LINKTYPE_* values.
LINK_NULL = 0
LINK_ETHERNET = 1
LINK_RAW = 101
LINK_LINUX_SLL = 113
LINK_IPV4 = 228
LINK_IPV6 = 229
LINK_LINUX_SLL2 = 276

LINK_NAMES = {
    LINK_NULL: "null",
    LINK_ETHERNET: "ethernet",
    LINK_RAW: "raw-ip",
    LINK_LINUX_SLL: "linux-sll",
    LINK_IPV4: "ipv4",
    LINK_IPV6: "ipv6",
    LINK_LINUX_SLL2: "linux-sll2",
}

ETH_IPV4 = 0x0800
ETH_ARP = 0x0806
ETH_IPV6 = 0x86DD
ETH_VLAN = (0x8100, 0x88A8, 0x9100)  # 802.1Q, 802.1ad (QinQ), legacy QinQ
MAX_VLAN_TAGS = 2

# BSD loopback (LINKTYPE_NULL) address families, in either byte order.
_NULL_IPV4 = {2}
_NULL_IPV6 = {24, 28, 30}  # NetBSD/OpenBSD, FreeBSD, macOS

PROTO_ICMP = 1
PROTO_TCP = 6
PROTO_UDP = 17
PROTO_ICMPV6 = 58
_PROTO_NAMES = {PROTO_ICMP: "icmp", PROTO_TCP: "tcp", PROTO_UDP: "udp", PROTO_ICMPV6: "icmpv6"}

# IPv6 extension headers that use the generic (next header, length) layout.
_IPV6_EXT = {0, 43, 60}  # hop-by-hop, routing, destination options
_IPV6_FRAGMENT = 44
_IPV6_NO_NEXT = 59
MAX_IPV6_EXT = 8

# Bit order matches Scapy's flag strings, so "SA" is a SYN-ACK in both.
_TCP_FLAG_LETTERS = "FSRPAUECN"

_U16 = struct.Struct("!H")
_U32 = struct.Struct("<I")
_U32_BE = struct.Struct("!I")


@dataclass(slots=True)
class Decoded:
    """Header fields of one packet. Fields the packet does not have stay None."""

    src_mac: str | None = None
    dst_mac: str | None = None
    ethertype: int | None = None
    vlan: int | None = None
    ip_version: int | None = None
    src: str | None = None
    dst: str | None = None
    ttl: int | None = None
    proto: str | None = None  # tcp, udp, icmp, icmpv6, arp, or "ip-<n>" / "eth-0x<n>"
    fragment: bool = False  # a non-first IP fragment: no transport header in it
    sport: int | None = None
    dport: int | None = None
    tcp_flags: str | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    payload_offset: int | None = None  # where the transport payload starts in the bytes
    payload_len: int = 0  # payload bytes actually captured
    malformed: str | None = None  # why decoding stopped early, if it did


def _mac(data: bytes, offset: int) -> str:
    return data[offset : offset + 6].hex(":")


def decode(linktype: int, data: bytes) -> Decoded:
    """Decode one captured frame of the given pcap link type. Never raises on bad bytes."""
    d = Decoded()
    if linktype == LINK_ETHERNET:
        _ethernet(d, data)
    elif linktype in (LINK_RAW, LINK_IPV4, LINK_IPV6):
        _ip(d, data, 0, None)
    elif linktype == LINK_LINUX_SLL:
        _sll(d, data)
    elif linktype == LINK_LINUX_SLL2:
        _sll2(d, data)
    elif linktype == LINK_NULL:
        _null(d, data)
    else:
        d.malformed = f"unsupported link type {linktype}"
    return d


def _ethernet(d: Decoded, data: bytes) -> None:
    if len(data) < 14:
        d.malformed = "ethernet header cut short"
        return
    d.dst_mac = _mac(data, 0)
    d.src_mac = _mac(data, 6)
    (ethertype,) = _U16.unpack_from(data, 12)
    offset = 14
    for _ in range(MAX_VLAN_TAGS):
        if ethertype not in ETH_VLAN:
            break
        if len(data) < offset + 4:
            d.malformed = "vlan tag cut short"
            return
        (tci,) = _U16.unpack_from(data, offset)
        if d.vlan is None:
            d.vlan = tci & 0x0FFF  # the outer tag
        (ethertype,) = _U16.unpack_from(data, offset + 2)
        offset += 4
    _ethertype(d, data, offset, ethertype)


def _sll(d: Decoded, data: bytes) -> None:
    # Linux cooked capture v1: 16-byte header, protocol in the last two bytes.
    if len(data) < 16:
        d.malformed = "linux-sll header cut short"
        return
    (addr_len,) = _U16.unpack_from(data, 4)
    if addr_len == 6:
        d.src_mac = _mac(data, 6)
    (proto,) = _U16.unpack_from(data, 14)
    _ethertype(d, data, 16, proto)


def _sll2(d: Decoded, data: bytes) -> None:
    # Linux cooked capture v2: 20-byte header, protocol first.
    if len(data) < 20:
        d.malformed = "linux-sll2 header cut short"
        return
    (proto,) = _U16.unpack_from(data, 0)
    if data[11] == 6:  # link-layer address length
        d.src_mac = _mac(data, 12)
    _ethertype(d, data, 20, proto)


def _null(d: Decoded, data: bytes) -> None:
    # BSD loopback: a 4-byte address family in the capturing host's byte order.
    if len(data) < 4:
        d.malformed = "loopback header cut short"
        return
    family = _U32.unpack_from(data, 0)[0]
    if family > 0xFFFF:
        family = _U32_BE.unpack_from(data, 0)[0]
    if family in _NULL_IPV4:
        _ethertype(d, data, 4, ETH_IPV4)
    elif family in _NULL_IPV6:
        _ethertype(d, data, 4, ETH_IPV6)
    else:
        d.proto = f"null-af-{family}"


def _ethertype(d: Decoded, data: bytes, offset: int, ethertype: int) -> None:
    d.ethertype = ethertype
    if ethertype in (ETH_IPV4, ETH_IPV6):
        _ip(d, data, offset, 4 if ethertype == ETH_IPV4 else 6)
    elif ethertype == ETH_ARP:
        d.proto = "arp"
    else:
        d.proto = f"eth-0x{ethertype:04x}"


def _ip(d: Decoded, data: bytes, offset: int, expected: int | None) -> None:
    if len(data) <= offset:
        d.malformed = "ip header missing"
        return
    version = data[offset] >> 4
    if expected is not None and version != expected:
        d.malformed = f"ip version {version} where {expected} was announced"
        return
    if version == 4:
        _ipv4(d, data, offset)
    elif version == 6:
        _ipv6(d, data, offset)
    else:
        d.malformed = f"ip version {version}"


def _ipv4(d: Decoded, data: bytes, offset: int) -> None:
    if len(data) < offset + 20:
        d.malformed = "ipv4 header cut short"
        return
    ihl = (data[offset] & 0x0F) * 4
    if ihl < 20:
        d.malformed = "ipv4 header length below 20"
        return
    if len(data) < offset + ihl:
        d.malformed = "ipv4 options cut short"
        return
    (total_len,) = _U16.unpack_from(data, offset + 2)
    if total_len == 0:
        # Outgoing packets captured on a host with TCP segmentation offload carry 0
        # here (the NIC fills it in later); Wireshark uses the captured length too.
        total_len = len(data) - offset
    if total_len < ihl:
        d.malformed = "ipv4 total length below header length"
        return
    d.ip_version = 4
    d.ttl = data[offset + 8]
    d.src = socket.inet_ntop(socket.AF_INET, data[offset + 12 : offset + 16])
    d.dst = socket.inet_ntop(socket.AF_INET, data[offset + 16 : offset + 20])
    (frag,) = _U16.unpack_from(data, offset + 6)
    proto = data[offset + 9]
    # Ignore Ethernet padding after the IP packet; respect the snap length before it.
    end = min(len(data), offset + total_len)
    if frag & 0x1FFF:
        d.fragment = True
        d.proto = _PROTO_NAMES.get(proto, f"ip-{proto}")
        return
    _transport(d, data, offset + ihl, end, proto)


def _ipv6(d: Decoded, data: bytes, offset: int) -> None:
    if len(data) < offset + 40:
        d.malformed = "ipv6 header cut short"
        return
    d.ip_version = 6
    (payload_len,) = _U16.unpack_from(data, offset + 4)
    nxt = data[offset + 6]
    d.ttl = data[offset + 7]  # hop limit
    d.src = socket.inet_ntop(socket.AF_INET6, data[offset + 8 : offset + 24])
    d.dst = socket.inet_ntop(socket.AF_INET6, data[offset + 24 : offset + 40])
    end = min(len(data), offset + 40 + payload_len) if payload_len else len(data)  # 0: jumbogram
    pos = offset + 40
    for _ in range(MAX_IPV6_EXT):
        if nxt in _IPV6_EXT:
            if end < pos + 2:
                d.malformed = "ipv6 extension header cut short"
                return
            nxt, ext_len = data[pos], (data[pos + 1] + 1) * 8
            pos += ext_len
        elif nxt == _IPV6_FRAGMENT:
            if end < pos + 8:
                d.malformed = "ipv6 fragment header cut short"
                return
            (frag,) = _U16.unpack_from(data, pos + 2)
            nxt = data[pos]
            pos += 8
            if frag & 0xFFF8:  # offset != 0: not the first fragment
                d.fragment = True
                d.proto = _PROTO_NAMES.get(nxt, f"ip-{nxt}")
                return
        else:
            break
    else:
        d.malformed = "too many ipv6 extension headers"
        return
    if nxt == _IPV6_NO_NEXT:
        d.proto = "ip-59"
        return
    if pos > end:
        d.malformed = "ipv6 extension header cut short"
        return
    _transport(d, data, pos, end, nxt)


def _transport(d: Decoded, data: bytes, offset: int, end: int, proto: int) -> None:
    d.proto = _PROTO_NAMES.get(proto, f"ip-{proto}")
    if proto == PROTO_TCP:
        if end < offset + 20:
            d.malformed = "tcp header cut short"
            return
        d.sport, d.dport = _U16.unpack_from(data, offset)[0], _U16.unpack_from(data, offset + 2)[0]
        hdr_len = (data[offset + 12] >> 4) * 4
        if hdr_len < 20:
            d.malformed = "tcp header length below 20"
            return
        bits = ((data[offset + 12] & 0x01) << 8) | data[offset + 13]
        d.tcp_flags = "".join(c for i, c in enumerate(_TCP_FLAG_LETTERS) if bits >> i & 1)
        if end < offset + hdr_len:
            d.malformed = "tcp options cut short"
            return
        d.payload_offset = offset + hdr_len
    elif proto == PROTO_UDP:
        if end < offset + 8:
            d.malformed = "udp header cut short"
            return
        d.sport, d.dport = _U16.unpack_from(data, offset)[0], _U16.unpack_from(data, offset + 2)[0]
        d.payload_offset = offset + 8
    elif proto in (PROTO_ICMP, PROTO_ICMPV6):
        if end < offset + 4:
            d.malformed = "icmp header cut short"
            return
        d.icmp_type, d.icmp_code = data[offset], data[offset + 1]
        return
    else:
        return
    d.payload_len = max(0, end - d.payload_offset)


def payload(d: Decoded, data: bytes) -> bytes:
    """The captured transport payload (empty if there is none)."""
    if d.payload_offset is None:
        return b""
    return data[d.payload_offset : d.payload_offset + d.payload_len]
