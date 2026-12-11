"""Traffic summaries computed from the packet DataFrame (frame.py)."""

from __future__ import annotations

import pandas as pd

from packetscope.dns import DnsStats
from packetscope.extract import Events
from packetscope.flows import STATES
from packetscope.models import (
    Applications,
    DnsDomain,
    DnsHost,
    FlowSummary,
    ProtocolShare,
    Talker,
    TldUse,
)

RCODE_NXDOMAIN = 3
NO_IP = "non-ip"  # ARP, other ethertypes, and frames that did not decode as far as IP


def protocol_mix(packets: pd.DataFrame) -> list[ProtocolShare]:
    """Packets and bytes per protocol, largest byte count first."""
    if packets.empty:
        return []
    proto = packets["proto"].astype("str").fillna(NO_IP)
    malformed = packets["malformed"].notna()
    proto = proto.where(~(malformed & packets["proto"].isna()), "malformed")
    grouped = packets.assign(proto=proto).groupby("proto", observed=True)["length"]
    table = pd.DataFrame({"packets": grouped.size(), "bytes": grouped.sum()})
    table = table.sort_values(["bytes", "packets"], ascending=False, kind="stable")
    total_packets, total_bytes = len(packets), int(packets["length"].sum())
    return [
        ProtocolShare(
            protocol=str(name),
            packets=int(row.packets),
            bytes=int(row.bytes),
            packet_share=row.packets / total_packets,
            byte_share=row.bytes / total_bytes if total_bytes else 0.0,
        )
        for name, row in table.iterrows()
    ]


def top_talkers(packets: pd.DataFrame, n: int = 10) -> list[Talker]:
    """The n IP addresses that sent and received the most bytes."""
    ip = packets[packets["src"].notna() & packets["dst"].notna()]
    if ip.empty:
        return []
    sent = ip.groupby("src")["length"].agg(["size", "sum"])
    received = ip.groupby("dst")["length"].agg(["size", "sum"])
    peers = pd.concat([ip[["src", "dst"]], ip[["dst", "src"]].set_axis(["src", "dst"], axis=1)])
    peer_counts = peers.drop_duplicates().groupby("src").size()
    table = pd.DataFrame(
        {
            "packets_sent": sent["size"],
            "bytes_sent": sent["sum"],
            "packets_received": received["size"],
            "bytes_received": received["sum"],
            "peers": peer_counts,
        }
    ).fillna(0)
    table["bytes_total"] = table["bytes_sent"] + table["bytes_received"]
    table = table.rename_axis("address").reset_index()
    table = table.sort_values(["bytes_total", "address"], ascending=[False, True], kind="stable")
    return [
        Talker(
            address=str(row["address"]),
            packets_sent=int(row["packets_sent"]),
            packets_received=int(row["packets_received"]),
            bytes_sent=int(row["bytes_sent"]),
            bytes_received=int(row["bytes_received"]),
            peers=int(row["peers"]),
        )
        for row in table.head(n).to_dict("records")
    ]


def applications(events: Events) -> Applications:
    responses = [e for e in events.dns if e.response]
    return Applications(
        dns_queries=len(events.dns) - len(responses),
        dns_responses=len(responses),
        dns_nxdomain=sum(1 for e in responses if e.rcode == RCODE_NXDOMAIN),
        dns_undecodable=events.dns_errors,
        http_requests=len(events.http),
        tls_client_hellos=len(events.tls),
        tls_with_sni=sum(1 for e in events.tls if e.sni),
        ftp_commands=len(events.ftp),
    )


def connection_states(flows: pd.DataFrame) -> dict[str, int]:
    """TCP flows per state, in the order of flows.STATES."""
    counts = flows.loc[flows["proto"] == "tcp", "state"].value_counts()
    return {state: int(counts.get(state, 0)) for state in STATES if counts.get(state, 0)}


def top_flows(flows: pd.DataFrame, n: int = 10) -> list[FlowSummary]:
    """The n flows that moved the most bytes."""
    if flows.empty:
        return []
    table = flows.assign(
        packets=flows["packets_c2s"] + flows["packets_s2c"],
        bytes=flows["bytes_c2s"] + flows["bytes_s2c"],
    ).sort_values(["bytes", "flow_id"], ascending=[False, True], kind="stable")
    return [
        FlowSummary(
            proto=str(row["proto"]),
            client=str(row["client"]),
            client_port=_optional_int(row["client_port"]),
            server=str(row["server"]),
            server_port=_optional_int(row["server_port"]),
            app=_optional_str(row["app"]),
            service=_optional_str(row["service"]),
            state=_optional_str(row["state"]),
            name=_optional_str(row["name"]),
            packets=int(row["packets"]),
            bytes=int(row["bytes"]),
            duration_s=float(row["duration_s"]),
        )
        for row in table.head(n).to_dict("records")
    ]


def _optional_int(value: object) -> int | None:
    return None if pd.isna(value) else int(value)  # type: ignore[call-overload]


def _optional_str(value: object) -> str | None:
    return None if pd.isna(value) else str(value)


def dns_hosts(stats: DnsStats, n: int = 10) -> list[DnsHost]:
    """The n clients that sent the most DNS queries."""
    return [
        DnsHost(
            client=str(row["client"]),
            queries=int(row["queries"]),
            peak_per_minute=int(row["peak_per_minute"]),
            answered=int(row["answered"]),
            nxdomain=int(row["nxdomain"]),
            nxdomain_rate=_optional_float(row["nxdomain_rate"]),
            unique_names=int(row["unique_names"]),
            max_label_len=int(row["max_label_len"]),
        )
        for row in stats.hosts.head(n).to_dict("records")
    ]


def dns_domains(stats: DnsStats, n: int = 10) -> list[DnsDomain]:
    """The n parent domains with the most distinct names below them."""
    return [
        DnsDomain(
            parent=str(row["parent"]),
            queries=int(row["queries"]),
            unique_subdomains=int(row["unique_subdomains"]),
            clients=int(row["clients"]),
            nxdomain=int(row["nxdomain"]),
            max_label_len=int(row["max_label_len"]),
            mean_entropy=_optional_float(row["mean_entropy"]),
            top_qtype=_optional_str(row["top_qtype"]),
            reverse=bool(row["reverse"]),
        )
        for row in stats.domains.head(n).to_dict("records")
    ]


def rare_tlds(stats: DnsStats) -> list[TldUse]:
    """Queried TLDs that are on the rare-TLD list, most queried first."""
    rare = stats.tlds[stats.tlds["rare"]]
    return [
        TldUse(
            tld=str(row["tld"]),
            queries=int(row["queries"]),
            names=int(row["names"]),
            clients=int(row["clients"]),
        )
        for row in rare.to_dict("records")
    ]


def _optional_float(value: object) -> float | None:
    return None if pd.isna(value) else float(value)  # type: ignore[arg-type]
