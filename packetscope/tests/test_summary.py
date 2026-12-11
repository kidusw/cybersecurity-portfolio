from pathlib import Path

import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP
from scapy.utils import wrpcap

from packetscope import frame, summary
from tests import captures

TESTDATA = Path(__file__).resolve().parent.parent / "testdata"


def test_protocol_mix_of_mixed() -> None:
    packets, _ = frame.build(TESTDATA / "mixed.pcap")
    mix = summary.protocol_mix(packets)
    assert [(s.protocol, s.packets) for s in mix] == [("tcp", 16), ("udp", 5), ("icmp", 2)]
    assert sum(s.packets for s in mix) == len(packets)
    assert sum(s.bytes for s in mix) == packets["length"].sum()
    assert sum(s.byte_share for s in mix) == pytest.approx(1)
    assert sum(s.packet_share for s in mix) == pytest.approx(1)


def test_protocol_mix_names_non_ip_and_malformed(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    arp = captures.at(captures.eth() / ARP(pdst=captures.WEB), 0)
    wrpcap(str(path), [arp, captures.malformed_ip()])
    packets, _ = frame.build(path)
    names = {s.protocol for s in summary.protocol_mix(packets)}
    assert names == {"arp", "malformed"}


def test_top_talkers_of_mixed() -> None:
    packets, _ = frame.build(TESTDATA / "mixed.pcap")
    talkers = summary.top_talkers(packets)
    client = talkers[0]
    assert client.address == captures.CLIENT
    # 2 DNS queries, 5 packets from each of 2 TCP sessions, 1 ping
    assert (client.packets_sent, client.packets_received) == (13, 9)
    assert client.peers == 2  # the resolver and the web server
    assert [t.address for t in talkers] == [
        captures.CLIENT,
        captures.WEB,
        captures.RESOLVER,
        captures.CLIENT6,
        captures.RESOLVER6,
    ]
    sent = sum(t.bytes_sent for t in talkers)
    assert sent == sum(t.bytes_received for t in talkers) == packets["length"].sum()


def test_top_talkers_limit_and_tie_order(tmp_path: Path) -> None:
    pkts = [
        captures.at(captures.eth() / IP(src=f"192.0.2.{i}", dst="192.0.2.200") / UDP(), i)
        for i in (3, 1, 2)
    ]
    path = tmp_path / "x.pcap"
    wrpcap(str(path), pkts)
    packets, _ = frame.build(path)
    talkers = summary.top_talkers(packets, n=3)
    assert [t.address for t in talkers] == ["192.0.2.200", "192.0.2.1", "192.0.2.2"]
    assert talkers[0].peers == 3


def test_empty() -> None:
    assert summary.protocol_mix(frame.empty()) == []
    assert summary.top_talkers(frame.empty()) == []


def test_applications_states_and_top_flows(tmp_path: Path) -> None:
    from packetscope import analysis

    path = tmp_path / "x.pcap"
    pkts = [*captures.mixed(), *captures.connect_scan(start=10), *captures.ftp_login(start=20)]
    wrpcap(str(path), pkts)
    result = analysis.run(path)

    apps = summary.applications(result.events)
    assert (apps.dns_queries, apps.dns_responses, apps.dns_nxdomain) == (3, 2, 1)
    assert (apps.http_requests, apps.tls_client_hellos, apps.tls_with_sni) == (1, 1, 1)
    assert apps.ftp_commands == 3

    assert summary.connection_states(result.flows) == {
        "established": 1,  # the FTP session, still open
        "closed": 2,
        "reset": 2,
        "rejected": 2,
        "unanswered": 1,
    }

    top = summary.top_flows(result.flows, n=3)
    assert len(top) == 3
    assert [f.bytes for f in top] == sorted((f.bytes for f in top), reverse=True)
    assert top[0].app == "ftp"
    assert (top[0].client, top[0].server_port, top[0].state) == (captures.CLIENT, 21, "established")


def test_empty_flow_summaries() -> None:
    from packetscope import flows

    assert summary.top_flows(flows.empty()) == []
    assert summary.connection_states(flows.empty()) == {}
