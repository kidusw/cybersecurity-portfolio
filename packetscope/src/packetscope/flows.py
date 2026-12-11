"""Group packets into bidirectional flows and track TCP connection state.

A flow is one conversation between two endpoints over one transport:
(proto, address A, port A, address B, port B) with the endpoints in a fixed
order, so both directions land in the same flow. ICMP and other IP traffic
without ports is grouped per address pair.

The client is the side that sent the SYN when one is seen. Otherwise it is
guessed from the ports: the side on a well-known or registered service port
is the server.

A later SYN on the same 5-tuple after the connection closed or was reset
starts a new flow (port reuse), and so does traffic after a long silence.
So each TCP flow is one connection, which is what the scan rules count.
"""

from __future__ import annotations

from collections.abc import Hashable
from dataclasses import dataclass
from typing import Any

import pandas as pd

from packetscope.extract import Events

TCP_IDLE_NS = 600 * 1_000_000_000  # TCP connections can sit idle for a while
OTHER_IDLE_NS = 120 * 1_000_000_000  # UDP "connections" are a request/response habit

SERVICES: dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    88: "kerberos",
    110: "pop3",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    389: "ldap",
    443: "https",
    445: "smb",
    465: "smtps",
    514: "syslog",
    587: "submission",
    636: "ldaps",
    853: "dns-over-tls",
    993: "imaps",
    995: "pop3s",
    1433: "mssql",
    1521: "oracle",
    1883: "mqtt",
    3306: "mysql",
    3389: "rdp",
    5353: "mdns",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    8080: "http-alt",
    8443: "https-alt",
    9200: "elasticsearch",
    27017: "mongodb",
}

STATES = ("established", "closed", "reset", "rejected", "unanswered", "midstream")

COLUMNS: dict[str, str] = {
    "flow_id": "int64",
    "proto": "category",
    "client": "category",
    "client_port": "UInt16",
    "server": "category",
    "server_port": "UInt16",
    "first_ts": "datetime64[ns, UTC]",
    "last_ts": "datetime64[ns, UTC]",
    "duration_s": "float64",
    "packets_c2s": "int64",
    "packets_s2c": "int64",
    "bytes_c2s": "int64",  # bytes on the wire
    "bytes_s2c": "int64",
    "payload_c2s": "int64",  # transport payload bytes captured
    "payload_s2c": "int64",
    "syns": "int64",  # SYNs from the client: more than 1 means retransmissions
    "state": "category",  # TCP only, one of STATES
    "app": "category",  # what the payload showed: dns, http, tls, ftp
    "service": "category",  # what the server port usually carries
    "name": "str",  # TLS server name or HTTP Host seen in the flow
}


def is_service_port(port: int) -> bool:
    return port in SERVICES or port < 1024


@dataclass(slots=True)
class _Flow:
    flow_id: int
    proto: str
    client: str
    client_port: int | None
    server: str
    server_port: int | None
    first: int
    last: int
    packets_c2s: int = 0
    packets_s2c: int = 0
    bytes_c2s: int = 0
    bytes_s2c: int = 0
    payload_c2s: int = 0
    payload_s2c: int = 0
    syns: int = 0
    synack: bool = False
    rst: bool = False
    rst_from_server: bool = False
    fin_c: bool = False
    fin_s: bool = False
    app: str | None = None

    def finished(self) -> bool:
        return self.rst or (self.fin_c and self.fin_s)

    def state(self) -> str | None:
        if self.proto != "tcp":
            return None
        if not self.syns and not self.synack:
            return "midstream"
        if not self.synack:
            return "rejected" if self.rst_from_server else "unanswered"
        if self.rst:
            return "reset"
        if self.fin_c and self.fin_s:
            return "closed"
        return "established"


def _none(value: Any) -> Any:
    return None if pd.isna(value) else value


def build(packets: pd.DataFrame, events: Events | None = None) -> tuple[pd.DataFrame, pd.Series]:
    """Return (flows, flow_id per packet). Packets without IP addresses get no flow."""
    flow_of_packet: list[int | None] = [None] * len(packets)
    flows: list[_Flow] = []
    active: dict[tuple[Hashable, ...], _Flow] = {}
    order = packets["ts"].argsort(kind="stable").tolist()
    cols = {
        name: packets[name].tolist()
        for name in ("ts", "src", "dst", "proto", "sport", "dport", "tcp_flags", "length")
    }
    payload_len, app = packets["payload_len"].tolist(), packets["app"].tolist()
    ts_ns = packets["ts"].astype("int64").tolist()
    for i in order:
        src, dst = _none(cols["src"][i]), _none(cols["dst"][i])
        if src is None or dst is None:
            continue
        proto = _none(cols["proto"][i]) or "ip"
        sport, dport = _none(cols["sport"][i]), _none(cols["dport"][i])
        flags = _none(cols["tcp_flags"][i]) or ""
        now = ts_ns[i]
        a, b = (src, sport or 0), (dst, dport or 0)
        key = (proto, *min(a, b), *max(a, b))
        flow = active.get(key)
        pure_syn = "S" in flags and "A" not in flags
        idle = TCP_IDLE_NS if proto == "tcp" else OTHER_IDLE_NS
        if flow is None or now - flow.last > idle or (pure_syn and flow.finished()):
            flow = _new_flow(len(flows), proto, src, sport, dst, dport, flags, now)
            flows.append(flow)
            active[key] = flow
        flow_of_packet[i] = flow.flow_id
        flow.last = max(flow.last, now)
        from_client = src == flow.client and sport == flow.client_port
        size, data = int(cols["length"][i]), int(payload_len[i])
        if from_client:
            flow.packets_c2s += 1
            flow.bytes_c2s += size
            flow.payload_c2s += data
        else:
            flow.packets_s2c += 1
            flow.bytes_s2c += size
            flow.payload_s2c += data
        if flow.app is None and not pd.isna(app[i]):
            flow.app = app[i]
        if flags:
            _tcp(flow, flags, from_client)
    frame = _frame(flows, _names(events, flow_of_packet) if events else {})
    ids = pd.Series(flow_of_packet, index=packets.index, dtype="Int64", name="flow_id")
    return frame, ids


def _new_flow(
    flow_id: int,
    proto: str,
    src: str,
    sport: int | None,
    dst: str,
    dport: int | None,
    flags: str,
    now: int,
) -> _Flow:
    sender_is_client = True
    if "S" in flags:
        sender_is_client = "A" not in flags  # a SYN-ACK comes from the server
    elif sport is not None and dport is not None:
        sender_is_client = not (is_service_port(sport) and not is_service_port(dport))
    if sender_is_client:
        return _Flow(flow_id, proto, src, sport, dst, dport, now, now)
    return _Flow(flow_id, proto, dst, dport, src, sport, now, now)


def _tcp(flow: _Flow, flags: str, from_client: bool) -> None:
    if "S" in flags:
        if "A" in flags:
            flow.synack = flow.synack or not from_client
        elif from_client:
            flow.syns += 1
    if "R" in flags:
        flow.rst = True
        flow.rst_from_server = flow.rst_from_server or not from_client
    if "F" in flags:
        if from_client:
            flow.fin_c = True
        else:
            flow.fin_s = True


def _names(events: Events, flow_of_packet: list[int | None]) -> dict[int, str]:
    """First TLS server name, else first HTTP Host, per flow."""
    names: dict[int, str] = {}
    for hello in events.tls:
        flow_id = flow_of_packet[hello.at.index]
        if flow_id is not None and hello.sni:
            names.setdefault(flow_id, hello.sni)
    for request in events.http:
        flow_id = flow_of_packet[request.at.index]
        if flow_id is not None and request.host:
            names.setdefault(flow_id, request.host)
    return names


def _frame(flows: list[_Flow], names: dict[int, str]) -> pd.DataFrame:
    rows: dict[str, list[Any]] = {name: [] for name in COLUMNS}
    for f in flows:
        values = {
            "flow_id": f.flow_id,
            "proto": f.proto,
            "client": f.client,
            "client_port": f.client_port,
            "server": f.server,
            "server_port": f.server_port,
            "first_ts": f.first,
            "last_ts": f.last,
            "duration_s": (f.last - f.first) / 1e9,
            "packets_c2s": f.packets_c2s,
            "packets_s2c": f.packets_s2c,
            "bytes_c2s": f.bytes_c2s,
            "bytes_s2c": f.bytes_s2c,
            "payload_c2s": f.payload_c2s,
            "payload_s2c": f.payload_s2c,
            "syns": f.syns,
            "state": f.state(),
            "app": f.app,
            "service": SERVICES.get(f.server_port) if f.server_port is not None else None,
            "name": names.get(f.flow_id),
        }
        for name, value in values.items():
            rows[name].append(value)
    data: dict[str, Any] = {}
    for name, dtype in COLUMNS.items():
        if name.endswith("_ts"):
            series = pd.Series(rows[name], dtype="int64")
            data[name] = pd.to_datetime(series, unit="ns", utc=True)
        else:
            data[name] = pd.Series(rows[name], dtype=dtype)
    return pd.DataFrame(data)


def empty() -> pd.DataFrame:
    return _frame([], {})
