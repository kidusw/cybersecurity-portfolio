"""Traffic summaries computed from the packet DataFrame (frame.py)."""

from __future__ import annotations

import pandas as pd

from packetscope.models import ProtocolShare, Talker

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
