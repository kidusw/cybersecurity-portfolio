from pathlib import Path

import pandas as pd
from scapy.layers.inet import IP, TCP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw
from scapy.utils import PcapWriter, wrpcap

from packetscope import frame
from tests import captures

TESTDATA = Path(__file__).resolve().parent.parent / "testdata"


def dtypes(df: pd.DataFrame) -> dict[str, str]:
    return {str(name): str(dtype) for name, dtype in df.dtypes.items()}


def test_columns_and_dtypes_are_pinned() -> None:
    packets, _ = frame.build(TESTDATA / "mixed.pcap")
    assert dtypes(packets) == frame.COLUMNS
    assert dtypes(frame.empty()) == frame.COLUMNS


def test_no_payload_is_kept() -> None:
    packets, _ = frame.build(TESTDATA / "mixed.pcap")
    for name in packets:
        assert not packets[name].map(lambda v: isinstance(v, bytes | bytearray)).any(), name


def test_mixed_rows() -> None:
    packets, _ = frame.build(TESTDATA / "mixed.pcap")
    assert len(packets) == len(captures.mixed())
    assert packets["ts"].iloc[0] == pd.Timestamp(captures.T0, unit="s", tz="UTC")
    assert packets["ts"].is_monotonic_increasing

    http = packets[(packets["dport"] == 80) | (packets["sport"] == 80)]
    assert list(http["tcp_flags"]) == ["S", "SA", "A", "PA", "PA", "FA", "FA", "A"]
    request = http.iloc[3]
    assert request["payload_len"] == len(
        b"GET /index.html HTTP/1.1\r\nHost: www.example.test\r\nUser-Agent: test\r\n\r\n"
    )

    v6 = packets[packets["ip_version"] == 6].iloc[0]
    assert (v6["src"], v6["dst"], v6["proto"], v6["dport"]) == (
        captures.CLIENT6,
        captures.RESOLVER6,
        "udp",
        53,
    )
    icmp = packets[packets["proto"] == "icmp"]
    assert list(icmp["icmp_type"]) == [8, 0]
    assert icmp["sport"].isna().all()
    assert packets["malformed"].isna().all()


def test_malformed_and_non_ip_rows(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    broadcast = Ether(src=captures.CLIENT_MAC, dst="ff:ff:ff:ff:ff:ff")
    arp = captures.at(broadcast / ARP(pdst=captures.WEB), 1)
    wrpcap(str(path), [arp, captures.malformed_ip()])
    packets, stats = frame.build(path)
    arp_row, bad = packets.iloc[0], packets.iloc[1]
    assert (arp_row["proto"], arp_row["dst_mac"]) == ("arp", "ff:ff:ff:ff:ff:ff")
    assert pd.isna(arp_row["malformed"])
    assert pd.isna(arp_row["src"])
    assert bad["malformed"] == "ipv4 header cut short"
    assert pd.isna(bad["proto"])
    assert stats.malformed == 1


def test_length_and_caplen(tmp_path: Path) -> None:
    pkt = captures.eth() / IP() / TCP() / Raw(b"x" * 200)
    path = tmp_path / "x.pcap"
    with PcapWriter(str(path), linktype=1, snaplen=96) as w:  # like `tcpdump -s 96`
        w.write_header(None)
        w.write_packet(bytes(pkt)[:96], sec=int(captures.T0), usec=0, wirelen=len(pkt))
    packets, stats = frame.build(path)
    row = packets.iloc[0]
    assert (row["length"], row["caplen"], row["payload_len"]) == (len(pkt), 96, 96 - 54)
    assert stats.wire_bytes == len(pkt)
    assert stats.malformed == 0
