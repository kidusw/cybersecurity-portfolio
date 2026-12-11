import math
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from scapy.utils import wrpcap

from packetscope import analysis, dns
from packetscope.analysis import Analysis
from tests import captures
from tests.captures import CLIENT, dga_names, dns_lookups, tunnel_names

TESTDATA = Path(__file__).resolve().parent.parent / "testdata"


def analyze(tmp_path: Path, pkts: list[Any]) -> Analysis:
    path = tmp_path / "x.pcap"
    wrpcap(str(path), sorted(pkts, key=lambda p: float(p.time)))
    return analysis.run(path)


def dtypes(df: pd.DataFrame) -> dict[str, str]:
    return {str(name): str(dtype) for name, dtype in df.dtypes.items()}


# --- names -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("name", "expected"),
    [
        ("www.example.test", ("example.test", "www", "test")),
        ("a.b.example.co.uk", ("example.co.uk", "a.b", "uk")),
        ("example.co.uk", ("example.co.uk", None, "uk")),
        ("co.uk", ("co.uk", None, "uk")),
        ("example.com", ("example.com", None, "com")),
        ("wpad", ("wpad", None, None)),
        (".", (".", None, None)),
        ("bucket.s3.amazonaws.com", ("bucket.s3.amazonaws.com", None, "com")),
        ("x.d123.cloudfront.net", ("d123.cloudfront.net", "x", "net")),
        ("10.2.0.192.in-addr.arpa", ("in-addr.arpa", "10.2.0.192", "arpa")),
        ("ip6.arpa", ("ip6.arpa", None, "arpa")),
    ],
)
def test_split_name(name: str, expected: tuple[str, str | None, str | None]) -> None:
    assert dns.split_name(name) == expected


@pytest.mark.parametrize(
    ("label", "bits"),
    [
        ("", 0.0),
        ("aaaa", 0.0),
        ("ab", 1.0),
        ("abcd", 2.0),
        ("abcdefghijklmnop", 4.0),  # 16 distinct characters: log2(16)
        ("aabb", 1.0),
    ],
)
def test_entropy_known_values(label: str, bits: float) -> None:
    assert dns.entropy(label) == pytest.approx(bits)
    assert math.copysign(1, dns.entropy(label)) == 1  # never -0.0


def test_entropy_separates_words_from_encoded_data() -> None:
    assert dns.entropy("subscriptionservice") < 3.5
    encoded = tunnel_names(1)[0].split(".")[0]
    assert dns.entropy(encoded) > 4.0


def test_bundled_lists() -> None:
    assert "co.uk" in dns.public_suffixes()
    assert "cloudfront.net" in dns.public_suffixes()
    assert "xyz" in dns.default_rare_tlds()
    assert "com" not in dns.default_rare_tlds()
    assert all(not s.startswith("#") and s == s.lower() for s in dns.public_suffixes())


# --- transactions --------------------------------------------------------------------------


def test_query_and_answer_count_once() -> None:
    result = analysis.run(TESTDATA / "mixed.pcap")
    tx = result.dns.transactions
    assert dtypes(tx) == dns.TRANSACTION_COLUMNS
    assert list(tx["qname"]) == ["www.example.test", "missing.example.test", "www.example.test"]
    assert list(tx["answered"]) == [True, True, False]
    assert tx["rcode"].tolist()[:2] == [0, 3]
    assert pd.isna(tx["rcode"].iloc[2])


def test_answer_without_its_query_still_counts(tmp_path: Path) -> None:
    answer = captures.dns_answer(CLIENT, "only-answer.example.test", 0, 9, rcode=3)
    tx = analyze(tmp_path, [answer]).dns.transactions
    assert len(tx) == 1
    assert (tx["client"].iloc[0], tx["answered"].iloc[0], tx["rcode"].iloc[0]) == (CLIENT, True, 3)


def test_retransmitted_query_counts_once(tmp_path: Path) -> None:
    q = [captures.dns_query(CLIENT, "slow.example.test", t, 77) for t in (0, 1, 2)]
    tx = analyze(tmp_path, q).dns.transactions
    assert len(tx) == 1
    assert tx["ts"].iloc[0] == pd.Timestamp(captures.T0, unit="s", tz="UTC")


def test_entropy_only_for_long_first_labels(tmp_path: Path) -> None:
    names = ["www.example.test", "abcdefghijklmnop.example.test", "abcdefghijklmnop.test"]
    tx = analyze(tmp_path, dns_lookups(CLIENT, names)).dns.transactions.set_index("qname")
    assert pd.isna(tx.loc["www.example.test", "entropy"])  # short
    assert tx.loc["abcdefghijklmnop.example.test", "entropy"] == pytest.approx(4.0)
    assert pd.isna(tx.loc["abcdefghijklmnop.test", "entropy"])  # it is the parent, not a subdomain


# --- per host --------------------------------------------------------------------------------


def test_peak_per_minute_is_a_sliding_window(tmp_path: Path) -> None:
    # 10 queries at 50-59 s and 10 at 61-70 s: 20 inside one 60 s window, though a
    # clock-minute count would split them 10 and 10. Then 5 more at 200-204 s.
    times = [*range(50, 60), *range(61, 71), *range(200, 205)]
    pkts = [captures.dns_query(CLIENT, f"n{i}.example.test", t, i) for i, t in enumerate(times)]
    host = analyze(tmp_path, pkts).dns.hosts.iloc[0]
    assert host["queries"] == 25
    assert host["peak_per_minute"] == 20
    assert host["mean_per_minute"] == pytest.approx(25 / ((204 - 50) / 60))


def test_window_boundary_is_exclusive() -> None:
    ts = pd.Series(pd.to_datetime([0, 60_000_000_000], unit="ns", utc=True))
    assert dns.peak_per_minute(ts) == 1  # exactly 60 s apart: not the same window
    assert dns.peak_per_minute(pd.Series([], dtype="datetime64[ns, UTC]")) == 0


def test_nxdomain_rate_needs_enough_answers(tmp_path: Path) -> None:
    few = dns_lookups("192.0.2.21", dga_names(3), rcode=3)
    many = dns_lookups("192.0.2.22", dga_names(12), rcode=3) + dns_lookups(
        "192.0.2.22", ["ok1.example.test", "ok2.example.test", "ok3.example.test"], start=30
    )
    hosts = analyze(tmp_path, [*few, *many]).dns.hosts.set_index("client")
    assert dtypes(hosts.reset_index()) == dns.HOST_COLUMNS
    assert hosts.loc["192.0.2.21", "nxdomain"] == 3
    assert pd.isna(hosts.loc["192.0.2.21", "nxdomain_rate"])  # 3 of 3 is not "100%"
    assert hosts.loc["192.0.2.22", "nxdomain_rate"] == pytest.approx(12 / 15)


def test_hosts_sorted_by_queries(tmp_path: Path) -> None:
    a = dns_lookups("192.0.2.31", ["a.example.test"])
    b = dns_lookups("192.0.2.32", ["b.example.test", "c.example.test"])
    assert list(analyze(tmp_path, [*a, *b]).dns.hosts["client"]) == ["192.0.2.32", "192.0.2.31"]


# --- per domain ------------------------------------------------------------------------------


def test_tunnel_like_traffic(tmp_path: Path) -> None:
    names = tunnel_names(60)
    result = analyze(tmp_path, dns_lookups("192.0.2.77", names, gap=0.5, qtype="TXT"))
    domain = result.dns.domains.iloc[0]
    assert dtypes(result.dns.domains) == dns.DOMAIN_COLUMNS
    assert domain["parent"] == "example-c2.test"
    assert domain["unique_subdomains"] == 60
    assert domain["queries"] == 60
    assert domain["max_label_len"] == 50
    assert domain["scored_labels"] == 60
    assert domain["mean_entropy"] > 4.0
    assert domain["top_qtype"] == "TXT"
    host = result.dns.hosts.iloc[0]
    assert host["peak_per_minute"] == 60  # 60 queries in 30 s


def test_ordinary_browsing_stays_low(tmp_path: Path) -> None:
    result = analyze(tmp_path, dns_lookups(CLIENT, captures.browsing_names(), gap=5))
    domains = result.dns.domains.set_index("parent")
    assert domains["unique_subdomains"].max() <= 2
    assert domains["mean_entropy"].dropna().empty or domains["mean_entropy"].max() < 4
    assert bool(domains.loc["in-addr.arpa", "reverse"])
    assert (
        "d1a2b3c4d5e6f7g8h9.cloudfront.net" in domains.index
    )  # its own domain, not cloudfront.net
    assert result.dns.tlds["rare"].sum() == 0


def test_dga_like_traffic(tmp_path: Path) -> None:
    result = analyze(tmp_path, dns_lookups("192.0.2.88", dga_names(30), rcode=3))
    host = result.dns.hosts.iloc[0]
    assert (host["nxdomain"], host["nxdomain_rate"], host["parents"]) == (30, 1.0, 30)
    tld = result.dns.tlds.iloc[0]
    assert (tld["tld"], tld["queries"], tld["names"], bool(tld["rare"])) == ("xyz", 30, 30, True)


def test_custom_rare_tld_list(tmp_path: Path) -> None:
    result = analyze(tmp_path, dns_lookups(CLIENT, ["a.example.test", "b.example.zip"]))
    tlds = dns.tlds(result.dns.transactions, frozenset({"test"}))
    assert dict(zip(tlds["tld"], tlds["rare"], strict=True)) == {"test": True, "zip": False}


def test_no_dns() -> None:
    stats = dns.analyze([])
    assert stats.transactions.empty
    assert stats.hosts.empty
    assert stats.domains.empty
    assert stats.tlds.empty
    assert dtypes(stats.transactions) == dns.TRANSACTION_COLUMNS


def test_reused_query_id_later_is_a_new_lookup(tmp_path: Path) -> None:
    name = "poll.example.test"
    pkts = [
        captures.dns_query(CLIENT, name, 0, 5),
        captures.dns_answer(CLIENT, name, 0.01, 5),
        captures.dns_query(CLIENT, name, 60, 5),  # same id and name, a minute later
        captures.dns_answer(CLIENT, name, 60.01, 5, rcode=3),
    ]
    tx = analyze(tmp_path, pkts).dns.transactions
    assert len(tx) == 2
    assert tx["rcode"].tolist() == [0, 3]


def test_asking_again_after_an_answer_is_a_new_lookup(tmp_path: Path) -> None:
    name = "again.example.test"
    pkts = [
        captures.dns_query(CLIENT, name, 0, 6),
        captures.dns_answer(CLIENT, name, 0.01, 6),
        captures.dns_query(CLIENT, name, 1, 6),
    ]
    tx = analyze(tmp_path, pkts).dns.transactions
    assert tx["answered"].tolist() == [True, False]


def test_repeating_unanswered_query_is_not_one_endless_lookup(tmp_path: Path) -> None:
    # The same id and name every 4 s for a minute, never answered. Each transaction
    # spans at most 5 s from its first query, so the repeats pair up: 0+4, 8+12, ...
    pkts = [captures.dns_query(CLIENT, "beacon.example.test", t, 9) for t in range(0, 64, 4)]
    tx = analyze(tmp_path, pkts).dns.transactions
    assert len(tx) == 8
