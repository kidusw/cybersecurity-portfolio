from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from scapy.layers.inet import IP, UDP
from scapy.layers.l2 import ARP
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetscope import analysis, flows
from packetscope.analysis import Analysis
from tests import captures
from tests.captures import CLIENT, SCANNER, WEB, tcp

TESTDATA = Path(__file__).resolve().parent.parent / "testdata"


def analyze(tmp_path: Path, pkts: list[Any]) -> Analysis:
    path = tmp_path / "x.pcap"
    wrpcap(str(path), pkts)
    return analysis.run(path)


def dtypes(df: pd.DataFrame) -> dict[str, str]:
    return {str(name): str(dtype) for name, dtype in df.dtypes.items()}


def test_mixed_flows() -> None:
    result = analysis.run(TESTDATA / "mixed.pcap")
    f = result.flows
    assert dtypes(f) == flows.COLUMNS
    assert dtypes(flows.empty()) == flows.COLUMNS
    assert len(f) == 6
    http = f[f["app"] == "http"].iloc[0]
    assert (http["client"], http["client_port"], http["server"], http["server_port"]) == (
        CLIENT,
        40001,
        WEB,
        80,
    )
    assert (http["state"], http["service"], http["name"]) == ("closed", "http", "www.example.test")
    assert (http["packets_c2s"], http["packets_s2c"]) == (5, 3)
    tls = f[f["app"] == "tls"].iloc[0]
    assert (tls["service"], tls["name"]) == ("https", "www.example.test")
    assert pd.isna(f[f["proto"] == "udp"]["state"]).all()
    assert (f["packets_c2s"] + f["packets_s2c"]).sum() == len(result.packets)
    assert result.packets["flow_id"].notna().all()


def test_both_directions_share_one_flow(tmp_path: Path) -> None:
    result = analyze(tmp_path, captures.tcp_session(0, 40000, 80, b"req", b"resp"))
    assert len(result.flows) == 1
    assert result.packets["flow_id"].nunique() == 1
    row = result.flows.iloc[0]
    assert (row["payload_c2s"], row["payload_s2c"]) == (3, 4)


def test_connect_scan_states(tmp_path: Path) -> None:
    result = analyze(tmp_path, captures.connect_scan())
    by_port = result.flows.set_index("server_port")
    assert by_port.loc[22, "state"] == "reset"  # handshake done, then the scanner's RST
    assert by_port.loc[80, "state"] == "reset"
    assert by_port.loc[23, "state"] == "rejected"  # closed: RST from the server
    assert by_port.loc[25, "state"] == "rejected"
    assert by_port.loc[135, "state"] == "unanswered"  # filtered
    assert by_port.loc[135, "syns"] == 2  # with one retransmission
    assert (result.flows["client"] == SCANNER).all()
    assert (result.flows["payload_c2s"] + result.flows["payload_s2c"] == 0).all()


def test_port_reuse_starts_a_new_flow(tmp_path: Path) -> None:
    first = captures.tcp_session(0, 40000, 80, b"one", b"1")
    second = captures.tcp_session(5, 40000, 80, b"two", b"2")
    result = analyze(tmp_path, [*first, *second])
    assert len(result.flows) == 2
    assert list(result.flows["state"]) == ["closed", "closed"]


def test_retransmitted_syn_stays_in_one_flow(tmp_path: Path) -> None:
    pkts = [tcp(CLIENT, 40000, WEB, 80, "S", t) for t in (0, 1, 3)]
    result = analyze(tmp_path, pkts)
    assert len(result.flows) == 1
    assert result.flows.iloc[0]["syns"] == 3


def test_midstream_flow_guesses_the_server_from_the_port(tmp_path: Path) -> None:
    # The capture starts after the handshake, with the server speaking first.
    pkts = [
        tcp(WEB, 443, CLIENT, 51000, "PA", 0, b"data"),
        tcp(CLIENT, 51000, WEB, 443, "A", 0.01),
    ]
    row = analyze(tmp_path, pkts).flows.iloc[0]
    assert (row["state"], row["client"], row["server_port"]) == ("midstream", CLIENT, 443)
    assert (row["packets_c2s"], row["packets_s2c"]) == (1, 1)


def test_syn_ack_first_still_finds_the_client(tmp_path: Path) -> None:
    pkts = [
        tcp(WEB, 8000, CLIENT, 51000, "SA", 0),  # the SYN was not captured
        tcp(CLIENT, 51000, WEB, 8000, "A", 0.01),
    ]
    row = analyze(tmp_path, pkts).flows.iloc[0]
    assert (row["client"], row["server_port"], row["state"]) == (CLIENT, 8000, "established")


def test_long_silence_splits_udp(tmp_path: Path) -> None:
    def ntp(t: float) -> Any:
        pkt = captures.eth() / IP(src=CLIENT, dst=WEB) / UDP(sport=40123, dport=123) / Raw(b"x")
        return captures.at(pkt, t)

    result = analyze(tmp_path, [ntp(0), ntp(60), ntp(60 + 121)])
    assert list(result.flows["packets_c2s"]) == [2, 1]
    assert result.flows.iloc[0]["service"] == "ntp"


def test_non_ip_packets_get_no_flow(tmp_path: Path) -> None:
    arp = captures.at(captures.eth() / ARP(pdst=WEB), 0)
    result = analyze(tmp_path, [arp, captures.malformed_ip()])
    assert result.flows.empty
    assert result.packets["flow_id"].isna().all()


def test_out_of_order_packets_are_handled_by_time(tmp_path: Path) -> None:
    session = captures.tcp_session(0, 40000, 80, b"req", b"resp")
    shuffled = [session[1], session[0], *session[2:]]  # SYN-ACK written before SYN
    row = analyze(tmp_path, shuffled).flows.iloc[0]
    assert (row["client"], row["state"]) == (CLIENT, "closed")


@pytest.mark.parametrize(
    ("port", "expected"), [(80, True), (1023, True), (8080, True), (51000, False)]
)
def test_is_service_port(port: int, expected: bool) -> None:
    assert flows.is_service_port(port) is expected


def test_flow_names_prefer_tls_then_http(tmp_path: Path) -> None:
    result = analyze(tmp_path, captures.http_login())
    assert set(result.flows["name"]) == {"intranet.example.test"}
