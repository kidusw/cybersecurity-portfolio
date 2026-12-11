"""PS-BEACON: a client checking in with the same destination on a regular schedule.

Implants call home on a timer ("sleep 60 s, then ask for work"). People and
most applications do not connect to one server at a steady rhythm for
minutes on end.

For each (client, server, server port, protocol), take the times of its
check-ins, then the gaps between them. A TCP check-in is a connection
start. UDP has no connections, and an implant that reuses its source port
keeps one long "flow", so a UDP check-in is a burst of client packets: those
less than BURST_GAP_S apart count as one. Jitter is the coefficient of
variation of the gaps: standard deviation / mean. It is independent of the
interval: a 60 s beacon with +-3 s of noise and a 5 s beacon with +-0.25 s
both have jitter 0.05. Human-driven traffic has jitter near 1 or above.

Known limits: implants can add large random jitter to evade exactly this,
and a missed check-in doubles one gap and raises the jitter. Protocols that
are periodic by design (DNS, NTP, NetBIOS, SSDP, mDNS, LLMNR) are allowed by
default, and DNS has its own rules; other periodic services (update checks,
monitoring agents) can be allowed by host or port.
"""

from __future__ import annotations

import numpy as np
import pandas as pd

from packetscope.analysis import Analysis
from packetscope.models import Finding
from packetscope.rules.common import Rule, as_int, attack, endpoint, iso, seconds
from packetscope.rules.config import BeaconConfig

BURST_GAP_S = 1.0
KEYS = ["client", "server", "server_port", "proto"]


def check_ins(analysis: Analysis, config: BeaconConfig) -> pd.DataFrame:
    """One row per check-in: KEYS, ts (seconds), flow_id."""
    flows = analysis.flows
    flows = flows[
        flows["server_port"].notna()
        & flows["proto"].isin(["tcp", "udp"])
        & ~flows["server_port"].isin(config.allow_ports)
        & ~flows["server"].isin(config.allow_hosts)
    ]
    tcp = flows[flows["proto"] == "tcp"]
    tcp_rows = pd.DataFrame(
        {
            **{k: tcp[k].astype(str) for k in ("client", "server", "proto")},
            "server_port": tcp["server_port"].astype("int64"),
            "ts": tcp["first_ts"].to_numpy(dtype="datetime64[ns]").astype("int64") / 1e9,
            "flow_id": tcp["flow_id"],
        }
    )
    udp = flows[flows["proto"] == "udp"][["flow_id", "client", "server", "server_port"]]
    packets = analysis.packets
    sent = packets[packets["flow_id"].isin(udp["flow_id"])][["flow_id", "src", "ts"]]
    sent = sent.merge(udp, on="flow_id")
    sent = sent[sent["src"].astype(str) == sent["client"].astype(str)].sort_values("ts")
    seconds_ = sent["ts"].to_numpy(dtype="datetime64[ns]").astype("int64") / 1e9
    sent = sent.assign(ts=seconds_)
    gap = sent.groupby("flow_id")["ts"].diff()
    starts = sent[gap.isna() | (gap >= BURST_GAP_S)]
    udp_rows = pd.DataFrame(
        {
            "client": starts["client"].astype(str),
            "server": starts["server"].astype(str),
            "proto": "udp",
            "server_port": starts["server_port"].astype("int64"),
            "ts": starts["ts"],
            "flow_id": starts["flow_id"],
        }
    )
    return pd.concat([tcp_rows, udp_rows], ignore_index=True)


def check(analysis: Analysis, config: BeaconConfig) -> list[Finding]:
    events = check_ins(analysis, config)
    flows = analysis.flows.set_index("flow_id")
    findings = []
    for (client, server, port, proto), group in events.groupby(KEYS):
        if len(group) < config.min_connections:
            continue
        starts = np.sort(group["ts"].to_numpy())
        span = float(starts[-1] - starts[0])
        if span < config.min_span_s:
            continue
        gaps = np.diff(starts)
        mean = float(gaps.mean())
        if mean < config.min_interval_s or mean <= 0:
            continue
        std = float(gaps.std())  # population standard deviation of the gaps
        jitter = std / mean
        if jitter > config.max_jitter:
            continue
        involved = flows.loc[group["flow_id"].unique()]
        name = involved["name"].dropna()
        target = endpoint(str(server), as_int(port))
        label = f" ({name.iloc[0]})" if len(name) else ""
        sent = int(involved["bytes_c2s"].sum())
        findings.append(
            RULE.finding(
                config,
                f"{client} connected to {target}{label} over {str(proto).upper()} "
                f"{len(group):,} times in "
                f"{seconds(span)}, every {seconds(mean)} on average with jitter {jitter:.1%} "
                f"(standard deviation {std:.1f} s; threshold {config.max_jitter:.0%}). "
                f"A steady rhythm like this is how implants check in with their controller; "
                f"update checks and monitoring agents can look the same.",
                {
                    "client": str(client),
                    "server": str(server),
                    "port": as_int(port),
                    "proto": str(proto),
                    "name": str(name.iloc[0]) if len(name) else None,
                    "connections": len(group),
                    "mean_interval_s": round(mean, 3),
                    "stdev_interval_s": round(std, 3),
                    "jitter": round(jitter, 4),
                    "bytes_sent": sent,
                    "first_seen": iso(involved["first_ts"].min()),
                    "last_seen": iso(involved["last_ts"].max()),
                },
            )
        )
    return findings


RULE = Rule(
    id="PS-BEACON",
    key="beacon",
    title="Regular check-ins (possible beaconing)",
    detects=(
        "A client connecting to the same destination many times at a steady interval, "
        "measured as the jitter (standard deviation / mean) of the gaps between connections."
    ),
    references=(attack("T1071"), attack("T1573")),
    check=check,
    evidence={
        "client, server, port, proto": "who checked in with what",
        "name": "TLS server name or HTTP Host, if seen",
        "connections": "check-ins counted",
        "mean_interval_s, stdev_interval_s": "mean and standard deviation of the gaps",
        "jitter": "standard deviation / mean",
        "bytes_sent": "bytes from the client in those flows",
        "first_seen, last_seen": "first and last check-in",
    },
    module_doc=__doc__,
)
