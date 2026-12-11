import gzip
import logging
from pathlib import Path
from typing import Any

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import CookedLinux, CookedLinuxV2, Loopback
from scapy.utils import EDecimal, PcapWriter, wrpcap, wrpcapng

from packetscope import frame, reader
from packetscope.reader import CaptureError, CaptureStats
from tests import captures

TESTDATA = Path(__file__).resolve().parent.parent / "testdata"


def scan(path: Path) -> CaptureStats:
    return frame.build(path)[1]


def write(path: Path, pkts: list[Any], **kw: Any) -> Path:
    wrpcap(str(path), pkts, **kw)
    return path


# --- format detection and unreadable files ---------------------------------------------


@pytest.mark.parametrize(
    ("content", "message"),
    [
        (b"", "is empty"),
        (b"GET / HTTP/1.1\r\n", "not a pcap or pcapng file"),
        (gzip.compress(b"\xd4\xc3\xb2\xa1" + bytes(20)), "gzip-compressed"),
    ],
)
def test_not_a_capture(tmp_path: Path, content: bytes, message: str) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes(content)
    with pytest.raises(CaptureError, match=message):
        scan(path)


def test_header_cut_short_is_a_capture_error(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    path.write_bytes((TESTDATA / "mixed.pcap").read_bytes()[:10])  # magic, half a header
    with pytest.raises(CaptureError, match="could not be opened as pcap"):
        scan(path)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(CaptureError, match="cannot read"):
        reader.detect_format(tmp_path / "nope.pcap")


def test_header_only_capture_has_no_packets(tmp_path: Path) -> None:
    path = tmp_path / "x.pcap"
    with PcapWriter(str(path), linktype=1) as w:
        w.write_header(None)
    packets, stats = frame.build(path)
    assert stats.packets == 0
    assert packets.empty
    assert stats.link_types == ["ethernet"]
    assert stats.first_ts is None
    assert stats.duration_s == 0.0
    assert not stats.truncated


@pytest.mark.parametrize(("name", "fmt"), [("mixed.pcap", "pcap"), ("mixed.pcapng", "pcapng")])
def test_detect_format(name: str, fmt: str) -> None:
    assert reader.detect_format(TESTDATA / name) == fmt


# --- timestamps --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("nano", "magic"), [(False, b"\xd4\xc3\xb2\xa1"), (True, b"\x4d\x3c\xb2\xa1")]
)
def test_pcap_timestamps(tmp_path: Path, nano: bool, magic: bytes) -> None:
    pkt = captures.eth() / IP() / TCP()
    pkt.time = EDecimal(int(captures.T0)) + EDecimal("0.000123")  # exact; a float is not
    path = write(tmp_path / "x.pcap", [pkt], nano=nano)
    assert path.read_bytes()[:4] == magic
    (raw,) = list(reader.read(path))
    assert raw.ts_ns == int(captures.T0) * 1_000_000_000 + 123_000


def test_pcapng_timestamps(tmp_path: Path) -> None:
    path = tmp_path / "x.pcapng"
    wrpcapng(str(path), [captures.at(captures.eth() / IP() / TCP(), 0.000123)])
    (raw,) = list(reader.read(path))
    assert raw.ts_ns == int(captures.T0) * 1_000_000_000 + 123_000


def test_raw_records_match_what_was_written() -> None:
    expected = captures.mixed()
    got = list(reader.read(TESTDATA / "mixed.pcap"))
    assert [r.data for r in got] == [bytes(p) for p in expected]
    assert {r.linktype for r in got} == {1}
    assert all(r.wirelen == len(r.data) for r in got)


# --- the committed fixtures --------------------------------------------------------------


@pytest.mark.parametrize("name", ["mixed.pcap", "mixed.pcapng"])
def test_mixed_capture(name: str) -> None:
    stats = scan(TESTDATA / name)
    expected = captures.mixed()
    assert stats.packets == len(expected)
    assert stats.wire_bytes == sum(len(p) for p in expected)
    assert stats.malformed == 0
    assert stats.link_types == ["ethernet"]
    assert stats.duration_s == pytest.approx(3.001)
    assert not stats.truncated
    assert stats.warnings == []


def test_malformed_packet_is_counted_not_fatal() -> None:
    stats = scan(TESTDATA / "malformed.pcap")
    assert stats.packets == 3
    assert stats.malformed == 1
    assert stats.malformed_reasons == {"ipv4 header cut short": 1}


def test_truncated_capture_reads_what_is_there() -> None:
    stats = scan(TESTDATA / "truncated.pcap")
    assert stats.truncated
    assert stats.packets == len(captures.mixed())  # the last one is partial
    assert stats.malformed == 1  # ...so its IP header is incomplete
    assert any("truncated" in w for w in stats.warnings)


def test_truncated_pcapng(tmp_path: Path) -> None:
    full = tmp_path / "full.pcapng"
    wrpcapng(str(full), captures.mixed())
    cut = tmp_path / "cut.pcapng"
    cut.write_bytes(full.read_bytes()[:-10])
    stats = scan(cut)
    assert stats.truncated
    assert stats.packets == len(captures.mixed()) - 1  # a pcapng block is all or nothing


def test_scapy_warnings_stay_off_the_terminal(capsys: pytest.CaptureFixture[str]) -> None:
    scan(TESTDATA / "truncated.pcap")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_scapy_logger_is_restored_after_reading() -> None:
    log = logging.getLogger("scapy.runtime")
    handlers, propagate = list(log.handlers), log.propagate
    scan(TESTDATA / "truncated.pcap")
    assert log.handlers == handlers
    assert log.propagate == propagate


def test_logger_is_restored_when_the_caller_stops_early() -> None:
    log = logging.getLogger("scapy.runtime")
    handlers = list(log.handlers)
    stream = reader.read(TESTDATA / "mixed.pcap")
    next(stream)
    stream.close()
    assert log.handlers == handlers


# --- link types --------------------------------------------------------------------------

IPV4 = IP(src="192.0.2.1", dst="192.0.2.2") / TCP(sport=1234, dport=80)


@pytest.mark.parametrize(
    ("pkt", "linktype", "name"),
    [
        (captures.eth() / IPV4, 1, "ethernet"),
        (IPV4, 101, "raw-ip"),
        (CookedLinux(proto=0x0800) / IPV4, 113, "linux-sll"),
        (CookedLinuxV2(proto=0x0800) / IPV4, 276, "linux-sll2"),
        (Loopback(type=2) / IPV4, 0, "null"),
        (IPV4, 228, "ipv4"),
        (IPv6(src="2001:db8::1", dst="2001:db8::2") / TCP(sport=1234, dport=80), 229, "ipv6"),
    ],
)
def test_supported_link_types_decode_to_tcp(
    tmp_path: Path, pkt: Any, linktype: int, name: str
) -> None:
    path = write(tmp_path / "x.pcap", [captures.at(pkt, 0)], linktype=linktype)
    packets, stats = frame.build(path)
    assert stats.link_types == [name]
    assert stats.malformed == 0
    row = packets.iloc[0]
    assert row["proto"] == "tcp"
    assert (row["sport"], row["dport"]) == (1234, 80)


def test_unsupported_link_type_is_named(tmp_path: Path) -> None:
    path = write(
        tmp_path / "x.pcap", [captures.at(captures.eth() / IPV4, 0)], linktype=147
    )  # USER0
    stats = scan(path)
    assert stats.link_types == ["unsupported (147)"]
    assert stats.malformed_reasons == {"unsupported link type 147": 1}


# --- progress ----------------------------------------------------------------------------


def test_progress_reaches_the_file_size() -> None:
    calls: list[tuple[int, int]] = []
    _, stats = frame.build(TESTDATA / "mixed.pcap", lambda done, total: calls.append((done, total)))
    assert len(calls) == stats.packets
    assert [done for done, _ in calls] == sorted(done for done, _ in calls)
    assert calls[-1] == (stats.size_bytes, stats.size_bytes)


def test_truncation_is_seen_every_time_in_one_process() -> None:
    # Scapy rate-limits a repeated warning (3rd within 5 s dropped, 2nd prefixed
    # "more "); PacketScope must flag every truncated read, not just the first two.
    from scapy.config import conf

    before = conf.warning_threshold
    for _ in range(4):
        assert scan(TESTDATA / "truncated.pcap").truncated
    assert conf.warning_threshold == before
