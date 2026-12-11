"""PS-PORT-SCAN: one source probing many ports on a host, or one port on many hosts.

A probe is a TCP connection attempt that carried no data in either direction:
refused (closed port), never answered (filtered port or no host), or opened
and immediately reset or closed (an open port, as a connect scan like
NetRecon's leaves it). Real clients send data on the connections they open,
so a busy browser opening hundreds of connections does not count.

Vertical scan: distinct ports probed on one host. Horizontal sweep: distinct
hosts probed on one port. Either must reach its threshold inside one sliding
window, so a slow trickle of failures over a day is not called a scan.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Hashable

import pandas as pd

from packetscope.analysis import Analysis
from packetscope.models import Finding
from packetscope.rules.common import Rule, address_key, as_int, attack, iso, plural, seconds
from packetscope.rules.config import PortScanConfig

OPEN_STATES = ("reset", "closed", "established")  # answered with SYN-ACK
STATE_WORDS = {
    "open": "answered (open)",
    "rejected": "refused (closed)",
    "unanswered": "unanswered",
}


def probes(flows: pd.DataFrame) -> pd.DataFrame:
    """TCP connection attempts that exchanged no data, with how each ended."""
    tcp = flows[
        (flows["proto"] == "tcp")
        & (flows["state"] != "midstream")
        & (flows["payload_c2s"] + flows["payload_s2c"] == 0)
    ]
    outcome = tcp["state"].astype(str).where(~tcp["state"].isin(OPEN_STATES), "open")
    return tcp.assign(outcome=outcome).sort_values("first_ts", kind="stable")


def peak_distinct(times: pd.Series, values: pd.Series, window_ns: int) -> int:
    """Most distinct values inside any window of window_ns (times must be sorted)."""
    t = times.to_numpy(dtype="datetime64[ns]").astype("int64")
    v = values.tolist()
    counts: Counter[Hashable] = Counter()
    best, left = 0, 0
    for right in range(len(t)):
        counts[v[right]] += 1
        while t[right] - t[left] >= window_ns:
            counts[v[left]] -= 1
            if not counts[v[left]]:
                del counts[v[left]]
            left += 1
        best = max(best, len(counts))
    return best


def _outcomes(group: pd.DataFrame) -> dict[str, int]:
    counts = group["outcome"].value_counts()
    return {key: int(counts.get(key, 0)) for key in STATE_WORDS if counts.get(key, 0)}


def _outcome_text(outcomes: dict[str, int]) -> str:
    return ", ".join(f"{n:,} {STATE_WORDS[k]}" for k, n in outcomes.items())


def _ports_text(ports: list[int]) -> str:
    shown = ", ".join(str(p) for p in ports[:15])
    return shown + (f" and {len(ports) - 15:,} more" if len(ports) > 15 else "")


def check(analysis: Analysis, config: PortScanConfig) -> list[Finding]:
    found = probes(analysis.flows)
    if found.empty:
        return []
    window_ns = int(config.window_s * 1e9)
    findings = []
    for (client, server), group in found.groupby(["client", "server"], observed=True):
        peak = peak_distinct(group["first_ts"], group["server_port"], window_ns)
        if peak < config.min_ports:
            continue
        ports = sorted(int(p) for p in group["server_port"].unique())
        span = (group["last_ts"].max() - group["first_ts"].min()).total_seconds()
        outcomes = _outcomes(group)
        findings.append(
            RULE.finding(
                config,
                f"{client} probed {plural(len(ports), 'port')} on {server} "
                f"({_ports_text(ports)}) in {seconds(span)} "
                f"({peak:,} within {seconds(config.window_s)}; threshold {config.min_ports}): "
                f"{_outcome_text(outcomes)}. None of these connections carried data.",
                {
                    "kind": "vertical",
                    "source": str(client),
                    "target": str(server),
                    "ports": len(ports),
                    "port_list": ports[:100],
                    "peak_in_window": peak,
                    "outcomes": outcomes,
                    "first_seen": iso(group["first_ts"].min()),
                    "last_seen": iso(group["last_ts"].max()),
                },
                title="Port scan (many ports on one host)",
            )
        )
    for (client, port), group in found.groupby(["client", "server_port"], observed=True):
        peak = peak_distinct(group["first_ts"], group["server"], window_ns)
        if peak < config.min_hosts:
            continue
        hosts = sorted((str(h) for h in group["server"].unique()), key=address_key)
        span = (group["last_ts"].max() - group["first_ts"].min()).total_seconds()
        outcomes = _outcomes(group)
        findings.append(
            RULE.finding(
                config,
                f"{client} probed port {port} on {plural(len(hosts), 'host')} in {seconds(span)} "
                f"({peak:,} within {seconds(config.window_s)}; threshold {config.min_hosts}): "
                f"{_outcome_text(outcomes)}. None of these connections carried data.",
                {
                    "kind": "horizontal",
                    "source": str(client),
                    "port": as_int(port),
                    "hosts": len(hosts),
                    "host_list": hosts[:100],
                    "peak_in_window": peak,
                    "outcomes": outcomes,
                    "first_seen": iso(group["first_ts"].min()),
                    "last_seen": iso(group["last_ts"].max()),
                },
                title="Port sweep (one port on many hosts)",
            )
        )
    return findings


RULE = Rule(
    id="PS-PORT-SCAN",
    key="port_scan",
    title="Port scan",
    detects=(
        "One source making many connection attempts that carry no data: many ports on one host "
        "(vertical scan) or one port on many hosts (horizontal sweep), within a sliding window."
    ),
    references=(attack("T1046"),),
    check=check,
    evidence={
        "kind": "`vertical` (many ports, one host) or `horizontal` (one port, many hosts)",
        "source": "the scanning address",
        "target, ports, port_list": "vertical: the host, how many ports, up to 100 of them",
        "port, hosts, host_list": "horizontal: the port, how many hosts, up to 100 of them",
        "peak_in_window": "most distinct ports (or hosts) inside one window",
        "outcomes": "probes per outcome: `open`, `rejected` (refused), `unanswered`",
        "first_seen, last_seen": "first and last probe",
    },
    module_doc=__doc__,
)
