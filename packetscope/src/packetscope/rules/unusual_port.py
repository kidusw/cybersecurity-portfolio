"""PS-UNUSUAL-PORT: a protocol on a port it does not normally use.

Attackers move traffic to unexpected ports to slip past port-based filters,
or put something other than TLS on 443 because 443 is always allowed. The
application of a flow comes from its payload (extract.py), not its port,
so the two can be compared:

- a known application (HTTP, TLS, DNS, FTP) on a server port outside its
  expected list, e.g. HTTP on 8081 or TLS on 4444;
- data on 443 or 8443 that never started with a TLS ClientHello (only for
  flows whose start was captured, since a mid-stream capture misses the
  hello);
- optionally, any server port outside an allow list.

One finding per (client, server, port, application), counting its flows.
"""

from __future__ import annotations

import pandas as pd

from packetscope.analysis import Analysis
from packetscope.models import Finding
from packetscope.rules.common import Rule, as_int, attack, endpoint, iso, plural
from packetscope.rules.config import UnusualPortConfig

TLS_PORTS = (443, 8443)
APP_NAMES = {"http": "HTTP", "tls": "TLS", "dns": "DNS", "ftp": "FTP"}


def _report(
    config: UnusualPortConfig, group: pd.DataFrame, what: str, why: str, kind: str
) -> Finding:
    first = group.iloc[0]
    target = endpoint(str(first["server"]), int(first["server_port"]))
    name = group["name"].dropna()
    label = f" ({name.iloc[0]})" if len(name) else ""
    return RULE.finding(
        config,
        f"{first['client']} sent {what} to {target}{label} in {plural(len(group), 'connection')}; "
        f"{why}",
        {
            "kind": kind,
            "client": str(first["client"]),
            "server": str(first["server"]),
            "port": int(first["server_port"]),
            "app": None if pd.isna(first["app"]) else str(first["app"]),
            "connections": len(group),
            "first_seen": iso(group["first_ts"].min()),
            "last_seen": iso(group["last_ts"].max()),
        },
    )


def check(analysis: Analysis, config: UnusualPortConfig) -> list[Finding]:
    flows = analysis.flows[analysis.flows["server_port"].notna()]
    findings: list[Finding] = []
    keys = ["client", "server", "server_port"]
    reported: set[tuple[str, str, int]] = set()

    known = flows[flows["app"].notna()]
    for (client, server, port, app), group in known.groupby([*keys, "app"], observed=True):
        expected = config.expected_ports.get(str(app))
        if expected is None or as_int(port) in expected:
            continue
        name = APP_NAMES.get(str(app), str(app))
        findings.append(
            _report(
                config,
                group,
                name,
                f"{name} is expected on {'port' if len(expected) == 1 else 'ports'} "
                f"{', '.join(str(p) for p in expected)}.",
                "app-port-mismatch",
            )
        )
        reported.add((str(client), str(server), as_int(port)))

    if config.check_tls_ports:
        opaque = flows[
            flows["server_port"].isin(TLS_PORTS)
            & flows["app"].isna()
            & (flows["proto"] == "tcp")
            & (flows["state"] != "midstream")
            & (flows["payload_c2s"] > 0)
        ]
        for _, group in opaque.groupby(keys, observed=True):
            port = int(group.iloc[0]["server_port"])
            findings.append(
                _report(
                    config,
                    group,
                    "data that was not TLS",
                    f"port {port} normally carries TLS, and none of these connections began "
                    f"with a TLS ClientHello.",
                    "not-tls-on-tls-port",
                )
            )
            reported.add((str(group.iloc[0]["client"]), str(group.iloc[0]["server"]), port))

    if config.allowed_server_ports:
        outside = flows[
            flows["proto"].isin(["tcp", "udp"])
            & ~flows["server_port"].isin(config.allowed_server_ports)
        ]
        for (client, server, port), group in outside.groupby(keys, observed=True):
            if (str(client), str(server), as_int(port)) in reported:
                continue
            findings.append(
                _report(
                    config,
                    group,
                    "traffic",
                    f"port {as_int(port)} is not in the allowed server ports.",
                    "port-not-allowed",
                )
            )
    return findings


RULE = Rule(
    id="PS-UNUSUAL-PORT",
    key="unusual_port",
    title="Protocol on an unusual port",
    detects=(
        "An application (identified from the payload) on a port it does not normally use, "
        "or data on a TLS port that is not TLS."
    ),
    references=(attack("T1571"),),
    check=check,
    evidence={
        "kind": "`app-port-mismatch`, `not-tls-on-tls-port` or `port-not-allowed`",
        "client, server, port": "the connection",
        "app": "application seen in the payload (`http`, `tls`, `dns`, `ftp`), or null",
        "connections": "flows counted",
        "first_seen, last_seen": "first and last flow",
    },
    module_doc=__doc__,
)
