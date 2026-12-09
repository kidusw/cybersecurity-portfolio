"""Milestone 0 smoke test: Scapy writes and reads pcap and pcapng here.

Reading capture files needs no capture driver, so this must pass on a
Windows machine without Npcap as well as on Linux CI.
"""

from pathlib import Path

import pytest
from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether
from scapy.utils import PcapReader, wrpcap, wrpcapng


def packets() -> list[object]:
    syn = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="10.0.0.5", dst="10.0.0.9")
        / TCP(sport=40000, dport=80, flags="S")
    )
    syn.time = 1_700_000_000.25
    query = (
        Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
        / IP(src="10.0.0.5", dst="10.0.0.53")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.test"))
    )
    query.time = 1_700_000_001.5
    return [syn, query]


@pytest.mark.parametrize(("name", "writer"), [("a.pcap", wrpcap), ("a.pcapng", wrpcapng)])
def test_round_trip(tmp_path: Path, name: str, writer: object) -> None:
    path = tmp_path / name
    writer(str(path), packets())  # type: ignore[operator]
    with PcapReader(str(path)) as reader:
        read = list(reader)
    assert len(read) == 2
    assert read[0][TCP].flags == "S"
    assert read[0][IP].dst == "10.0.0.9"
    assert float(read[0].time) == pytest.approx(1_700_000_000.25)
    assert read[1][DNS].qd[0].qname == b"example.test."
