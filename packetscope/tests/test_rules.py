"""Detection rules: a positive and a negative capture per rule, plus edge cases."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pandas as pd
import pytest
from scapy.layers.inet import IP, UDP
from scapy.packet import Raw
from scapy.utils import wrpcap

from packetscope import analysis
from packetscope.models import Finding, Severity
from packetscope.rules import engine
from packetscope.rules.common import address_key, as_int, endpoint, seconds, times
from packetscope.rules.config import RulesConfig
from packetscope.rules.port_scan import peak_distinct
from tests import captures
from tests.captures import CLIENT, SCANNER, SCENARIOS, WEB, at, eth, tcp

RULES_DATA = Path(__file__).resolve().parent.parent / "testdata" / "rules"


def run(path: Path, config: RulesConfig | None = None) -> list[Finding]:
    return engine.run(analysis.run(path), config or RulesConfig())


def capture(tmp_path: Path, pkts: list[Any]) -> Path:
    path = tmp_path / "x.pcap"
    wrpcap(str(path), sorted(pkts, key=lambda p: float(p.time)))
    return path


def configured(**rules: dict[str, Any]) -> RulesConfig:
    return RulesConfig.model_validate(rules)


# --- every scenario, from the committed captures --------------------------------------------


@pytest.mark.parametrize("name", sorted(SCENARIOS))
def test_scenario_raises_exactly_its_rules(name: str) -> None:
    _, expected = SCENARIOS[name]
    found = {f.rule_id for f in run(RULES_DATA / f"{name}.pcap")}
    assert found == expected


def test_every_rule_has_a_positive_scenario() -> None:
    covered = set().union(*(expected for _, expected in SCENARIOS.values()))
    assert covered == {rule.id for rule in engine.RULES}


def test_there_are_negative_scenarios() -> None:
    assert sum(not expected for _, expected in SCENARIOS.values()) >= 5


# --- engine -----------------------------------------------------------------------------


def test_rules_and_config_line_up() -> None:
    ids = [rule.id for rule in engine.RULES]
    assert len(ids) == len(set(ids))
    keys = {rule.key for rule in engine.RULES}
    assert keys == set(RulesConfig.model_fields) - {"rare_tlds"}
    for rule in engine.RULES:
        assert rule.references, rule.id
        assert rule.detects.endswith("."), rule.id


def test_findings_are_sorted_most_severe_first() -> None:
    findings = run(RULES_DATA / "cleartext_logins.pcap")
    ranks = [f.severity.rank for f in findings]
    assert ranks == sorted(ranks)
    assert findings[0].severity is Severity.HIGH
    assert findings[-1].rule_id == "PS-UNUSUAL-PORT"


def test_disabled_rule_is_not_run() -> None:
    config = configured(port_scan={"enabled": False})
    assert run(RULES_DATA / "port_scan_vertical.pcap", config) == []


def test_severity_can_be_changed() -> None:
    config = configured(port_scan={"severity": "critical"})
    (finding,) = run(RULES_DATA / "port_scan_vertical.pcap", config)
    assert finding.severity is Severity.CRITICAL


def test_at_or_above() -> None:
    findings = run(RULES_DATA / "cleartext_logins.pcap")
    assert len(engine.at_or_above(findings, Severity.HIGH)) == 4
    assert len(engine.at_or_above(findings, Severity.LOW)) == 5
    assert engine.at_or_above(findings, Severity.CRITICAL) == []


def test_findings_serialize_to_json() -> None:
    for name in SCENARIOS:
        for finding in run(RULES_DATA / f"{name}.pcap"):
            json.dumps(finding.model_dump(mode="json"))


# --- port scan --------------------------------------------------------------------------


def test_vertical_scan_evidence() -> None:
    (finding,) = run(RULES_DATA / "port_scan_vertical.pcap")
    assert finding.evidence["kind"] == "vertical"
    assert finding.evidence["source"] == SCANNER
    assert finding.evidence["ports"] == 30
    assert finding.evidence["outcomes"] == {"open": 3, "rejected": 22, "unanswered": 5}
    assert "3 answered (open), 22 refused (closed), 5 unanswered" in finding.explanation
    assert "(20, 21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 1000 and 15 more)" in (
        finding.explanation
    )
    assert finding.references[0].id == "T1046"


def test_sweep_lists_hosts_in_address_order() -> None:
    (finding,) = run(RULES_DATA / "port_sweep.pcap")
    hosts = finding.evidence["host_list"]
    assert isinstance(hosts, list)
    assert hosts[:3] == ["203.0.113.1", "203.0.113.2", "203.0.113.3"]
    assert finding.evidence["port"] == 445


def test_slow_scan_outside_the_window_is_not_reported(tmp_path: Path) -> None:
    # 25 refused ports, one every 5 s: 125 s in all, at most 12 inside 60 s.
    pkts = []
    for i in range(25):
        pkts.append(tcp(SCANNER, 52000 + i, WEB, 1000 + i, "S", i * 5))
        pkts.append(tcp(WEB, 1000 + i, SCANNER, 52000 + i, "RA", i * 5 + 0.001))
    path = capture(tmp_path, pkts)
    assert run(path) == []
    wide = configured(port_scan={"window_s": 300})
    assert [f.rule_id for f in run(path, wide)] == ["PS-PORT-SCAN"]


def test_peak_distinct_counts_inside_the_window_only() -> None:
    t = pd.Series(pd.to_datetime([0, 10, 20, 70, 75], unit="s", utc=True))
    v = pd.Series(["a", "b", "a", "c", "d"])
    assert peak_distinct(t, v, 60 * 10**9) == 3  # 20, 70, 75 -> a, c, d
    assert peak_distinct(t, v, 10 * 10**9) == 2  # 70, 75
    assert peak_distinct(t, v, 10**9) == 1


# --- beaconing --------------------------------------------------------------------------


def test_beacon_evidence() -> None:
    (finding,) = run(RULES_DATA / "beacon.pcap")
    assert finding.evidence["connections"] == 12
    assert finding.evidence["server"] == captures.C2
    assert finding.evidence["mean_interval_s"] == pytest.approx(60, abs=0.5)
    jitter = finding.evidence["jitter"]
    assert isinstance(jitter, float)
    assert 0.02 < jitter < 0.06
    assert "updates.example-c2.test" in finding.explanation


def test_ntp_is_allowed_by_default_but_beacons_without_the_allowance() -> None:
    path = RULES_DATA / "irregular_visits.pcap"
    assert run(path) == []
    (finding,) = run(path, configured(beacon={"allow_ports": []}))
    assert finding.evidence["port"] == 123
    assert finding.evidence["proto"] == "udp"
    assert finding.evidence["jitter"] == 0


def test_allowed_host_is_not_reported() -> None:
    config = configured(beacon={"allow_hosts": [captures.C2]})
    assert run(RULES_DATA / "beacon.pcap", config) == []


def test_too_few_or_too_quick_connections_are_not_beacons(tmp_path: Path) -> None:
    def pings(count: int, gap: float) -> list[Any]:
        pkts = []
        for i in range(count):
            udp = eth() / IP(src=CLIENT, dst=WEB) / UDP(sport=40000, dport=9999) / Raw(b"hi")
            pkts.append(at(udp, i * gap))
        return pkts

    (udp_beacon,) = run(capture(tmp_path, pings(12, 30)))  # one source port, one "flow"
    assert udp_beacon.evidence["connections"] == 12
    assert udp_beacon.evidence["proto"] == "udp"
    assert run(capture(tmp_path, pings(5, 120))) == []  # fewer than 8
    assert run(capture(tmp_path, pings(20, 1))) == []  # a 1 s rhythm, and under 5 minutes
    assert run(capture(tmp_path, pings(200, 2))) == []  # 2 s apart: a stream, not check-ins


# --- unusual ports ----------------------------------------------------------------------


def test_unusual_port_kinds() -> None:
    findings = run(RULES_DATA / "unusual_ports.pcap")
    kinds = sorted(str(f.evidence["kind"]) for f in findings)
    assert kinds == ["app-port-mismatch", "app-port-mismatch", "not-tls-on-tls-port"]
    ports = sorted(as_int(f.evidence["port"]) for f in findings)
    assert ports == [443, 4444, 8081]


def test_tls_port_check_can_be_turned_off() -> None:
    config = configured(unusual_port={"check_tls_ports": False})
    findings = run(RULES_DATA / "unusual_ports.pcap", config)
    assert {f.evidence["kind"] for f in findings} == {"app-port-mismatch"}


def test_expected_ports_can_be_extended() -> None:
    config = configured(unusual_port={"expected_ports": {"http": [80, 8081], "tls": [443, 4444]}})
    findings = run(RULES_DATA / "unusual_ports.pcap", config)
    assert [f.evidence["kind"] for f in findings] == ["not-tls-on-tls-port"]


def test_allow_list_does_not_repeat_what_was_reported() -> None:
    config = configured(unusual_port={"allowed_server_ports": [80]})
    assert len(run(RULES_DATA / "unusual_ports.pcap", config)) == 3


def test_server_port_allow_list() -> None:
    config = configured(unusual_port={"allowed_server_ports": [80, 443]})
    findings = run(RULES_DATA / "usual_ports.pcap", config)
    assert sorted(as_int(f.evidence["port"]) for f in findings) == [8080, 8443]
    assert {f.evidence["kind"] for f in findings} == {"port-not-allowed"}


# --- cleartext credentials ----------------------------------------------------------------


def test_cleartext_kinds_and_masking() -> None:
    findings = [
        f for f in run(RULES_DATA / "cleartext_logins.pcap") if f.rule_id == "PS-CLEARTEXT-CREDS"
    ]
    kinds = sorted(str(f.evidence["kind"]) for f in findings)
    assert kinds == ["ftp-login", "http-basic", "http-field", "http-field"]
    ftp = next(f for f in findings if f.evidence["kind"] == "ftp-login")
    assert ftp.evidence["masked"] == ["USER ad*** / PASS ****"]
    assert "CWE-319" in [r.id for r in ftp.references]


def test_no_secret_appears_in_any_finding() -> None:
    secrets = ("hunter2", "administrator", "YWRtaW5pc3RyYXRvcjpodW50ZXIy", "abc", "alice")
    for finding in run(RULES_DATA / "cleartext_logins.pcap"):
        text = json.dumps(finding.model_dump(mode="json"))
        for secret in secrets:
            assert f'"{secret}' not in text, (secret, text)
            assert f" {secret}" not in text, (secret, text)


def test_each_cleartext_kind_can_be_turned_off() -> None:
    config = configured(
        cleartext_creds={"http_basic": False, "http_secret_fields": False, "ftp": False},
        unusual_port={"enabled": False},
    )
    assert run(RULES_DATA / "cleartext_logins.pcap", config) == []


def test_bearer_token_is_its_own_kind(tmp_path: Path) -> None:
    request = (
        b"GET /api HTTP/1.1\r\nHost: api.example.test\r\n"
        b"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret\r\n\r\n"
    )
    pkts = [
        tcp(CLIENT, 42100, WEB, 80, "PA", 0, request),
        tcp(CLIENT, 42100, WEB, 80, "PA", 1, request),
    ]
    (finding,) = run(capture(tmp_path, pkts))
    assert finding.evidence["kind"] == "http-auth"
    assert finding.evidence["count"] == 2
    assert "twice" in finding.explanation
    assert "eyJ" not in finding.explanation
    off = configured(cleartext_creds={"http_other_auth": False})
    assert run(capture(tmp_path, pkts), off) == []


def test_pass_without_a_captured_user(tmp_path: Path) -> None:
    pkts = [tcp(CLIENT, 41000, WEB, 21, "PA", 0, b"PASS hunter2\r\n")]
    (finding,) = run(capture(tmp_path, pkts))
    assert finding.evidence["masked"] == ["USER (not captured) / PASS ****"]


# --- DNS ----------------------------------------------------------------------------------


def test_dns_tunnel_evidence() -> None:
    (finding,) = run(RULES_DATA / "dns_tunnel.pcap")
    assert finding.evidence["domain"] == "example-c2.test"
    assert finding.evidence["distinct_names"] == 60
    assert finding.evidence["top_qtype"] == "TXT"
    assert "bits of entropy per character (threshold 4.0)" in finding.explanation


def test_hex_tunnel_needs_the_long_label_path() -> None:
    (finding,) = run(RULES_DATA / "dns_hex_tunnel.pcap")
    entropy = finding.evidence["mean_entropy"]
    assert isinstance(entropy, float)
    assert 3.5 < entropy < 4.0  # hex alone would not reach the high-entropy threshold
    assert "labels run to 60 characters" in finding.explanation
    strict = configured(dns_tunnel={"min_label_len": 63})
    assert run(RULES_DATA / "dns_hex_tunnel.pcap", strict) == []


def test_allowed_domain_is_not_reported() -> None:
    config = configured(dns_tunnel={"allow_domains": ["Example-C2.test."]})
    assert run(RULES_DATA / "dns_tunnel.pcap", config) == []


def test_readable_cdn_names_are_not_a_tunnel() -> None:
    a = analysis.run(RULES_DATA / "dns_normal.pcap")
    cdn = a.dns.domains.set_index("parent").loc["example-cdn.test"]
    assert cdn["unique_subdomains"] == 30
    assert engine.run(a, RulesConfig()) == []


def test_dga_evidence() -> None:
    (finding,) = run(RULES_DATA / "dns_dga.pcap")
    assert finding.evidence["rate"] == 1.0
    examples = finding.evidence["examples"]
    assert isinstance(examples, list)
    assert len(examples) == 5
    assert all(str(e).endswith(".xyz") for e in examples)


def test_few_failures_need_enough_answers() -> None:
    # dns_normal has 2 NXDOMAIN of 41 answered: under 50%, and a lower bar still
    # needs min_answered lookups.
    config = configured(dns_nxdomain={"min_rate": 0.01, "min_answered": 100})
    assert run(RULES_DATA / "dns_normal.pcap", config) == []
    config = configured(dns_nxdomain={"min_rate": 0.01})
    assert [f.rule_id for f in run(RULES_DATA / "dns_normal.pcap", config)] == ["PS-DNS-NXDOMAIN"]


def test_dns_burst_threshold() -> None:
    (finding,) = run(RULES_DATA / "dns_burst.pcap")
    assert finding.evidence["peak_per_minute"] == 150
    assert run(RULES_DATA / "dns_burst.pcap", configured(dns_burst={"min_per_minute": 151})) == []


def test_rare_tld_list_can_be_replaced() -> None:
    a = analysis.run(RULES_DATA / "dns_dga.pcap", rare_tlds=frozenset({"test"}))
    assert not a.dns.tlds.set_index("tld").loc["xyz", "rare"]


# --- helpers ------------------------------------------------------------------------------


def test_helpers() -> None:
    assert endpoint("2001:db8::1", 443) == "[2001:db8::1]:443"
    assert endpoint("192.0.2.1", None) == "192.0.2.1"
    assert seconds(5) == "5.0 s"
    assert seconds(600) == "10.0 min"
    assert seconds(7200) == "2.0 h"
    assert times(1) == "once"
    assert times(3) == "3 times"
    assert sorted(["10.0.0.2", "2001:db8::1", "9.0.0.1", "x"], key=address_key) == [
        "9.0.0.1",
        "10.0.0.2",
        "2001:db8::1",
        "x",
    ]
    assert as_int("443") == 443


def test_demo_capture_raises_one_finding_per_planted_problem() -> None:
    findings = run(RULES_DATA.parent / "demo.pcap")
    assert sorted(f.rule_id for f in findings) == [
        "PS-BEACON",
        "PS-CLEARTEXT-CREDS",
        "PS-DNS-NXDOMAIN",
        "PS-DNS-TUNNEL",
        "PS-PORT-SCAN",
        "PS-UNUSUAL-PORT",
    ]
