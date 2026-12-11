"""DNS statistics per client host, per parent domain and per TLD.

Input is the DnsEvent list from extract.py. Each DNS transaction (client,
server, query id, name) counts once: from its query, or from its response
when only the response was captured (a capture taken on one side of a
resolver sees both; a capture of only inbound traffic may not).

Definitions (docs/design.md, DNS analysis):

- parent domain: the registered domain, i.e. the label left of the public
  suffix. "a.b.example.co.uk" -> "example.co.uk"; a name that is itself a
  public suffix or a single label is its own parent.
- subdomain part: what is left of the parent ("a.b"); unique subdomains per
  parent is the count of distinct full names below it.
- leftmost label entropy: Shannon entropy H = -sum(p_i * log2 p_i) over the
  characters of the first label, in bits per character. Ordinary labels
  ("www", "mail", "login-eu") score low; base32/base64/hex-encoded data
  scores high. Only labels of at least MIN_ENTROPY_LABEL characters are
  scored, because entropy says little about short strings.
- reverse lookups (in-addr.arpa, ip6.arpa) are marked: their names are
  addresses, so they look "random" and numerous by design.
"""

from __future__ import annotations

import math
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass
from functools import cache
from importlib import resources

import numpy as np
import pandas as pd

from packetscope.extract import DnsEvent

MIN_ENTROPY_LABEL = 16
MIN_RESPONSES_FOR_RATE = 10  # below this an NXDOMAIN rate is not reported
RCODE_NXDOMAIN = 3
WINDOW_NS = 60 * 1_000_000_000
MATCH_NS = 5 * 1_000_000_000  # answers and retransmissions arrive within this of the query
REVERSE_ZONES = ("in-addr.arpa", "ip6.arpa")

TRANSACTION_COLUMNS: dict[str, str] = {
    "ts": "datetime64[ns, UTC]",
    "client": "category",
    "server": "category",
    "id": "int64",
    "qname": "str",
    "qtype": "category",
    "answered": "bool",  # a response was captured
    "rcode": "Int64",  # missing when unanswered
    "parent": "str",
    "subdomain": "str",  # missing when the name is its own parent
    "tld": "category",  # missing for single-label names
    "first_label": "str",
    "max_label_len": "int64",
    "name_len": "int64",
    "entropy": "float64",  # of the first label; NaN when shorter than MIN_ENTROPY_LABEL
    "reverse": "bool",
}


def _read_list(name: str) -> frozenset[str]:
    text = resources.files("packetscope").joinpath("data", name).read_text(encoding="utf-8")
    entries = (line.split("#", 1)[0].strip().lower() for line in text.splitlines())
    return frozenset(entry for entry in entries if entry)


@cache
def public_suffixes() -> frozenset[str]:
    return _read_list("public_suffixes.txt")


@cache
def default_rare_tlds() -> frozenset[str]:
    return _read_list("rare_tlds.txt")


def split_name(name: str) -> tuple[str, str | None, str | None]:
    """Return (parent domain, subdomain part or None, TLD or None) for a query name."""
    labels = name.split(".")
    if name in ("", ".") or len(labels) == 1:
        return name, None, None
    suffixes = public_suffixes()
    for zone in REVERSE_ZONES:
        if name == zone or name.endswith("." + zone):
            sub = name[: -len(zone) - 1] or None
            return zone, sub, "arpa"
    # The longest matching multi-label suffix decides; the default suffix is the TLD.
    suffix_len = 1
    for n in range(len(labels) - 1, 1, -1):
        if ".".join(labels[-n:]) in suffixes:
            suffix_len = n
            break
    keep = min(len(labels), suffix_len + 1)
    parent = ".".join(labels[-keep:])
    sub = ".".join(labels[:-keep]) or None
    return parent, sub, labels[-1]


def entropy(label: str) -> float:
    """Shannon entropy of label in bits per character (0.0 for an empty label)."""
    if not label:
        return 0.0
    n = len(label)
    return abs(-sum(c / n * math.log2(c / n) for c in Counter(label).values()))  # no -0.0


def transactions(events: Iterable[DnsEvent]) -> pd.DataFrame:
    """One row per DNS transaction, with the name split and scored.

    Packets with the same (client, server, id, name) belong to one transaction
    only within MATCH_NS of its first packet: resolvers and clients reuse query ids,
    so the same id and name a minute later is a new lookup. A query after the
    transaction was answered also starts a new one; a query repeated before an
    answer is a retransmission of the same one.
    """
    rows: list[dict[str, object]] = []
    open_: dict[tuple[str, str, int, str], tuple[dict[str, object] | None, int]] = {}
    for e in events:
        if e.qname is None:
            continue  # unsolicited answers (mDNS announcements) carry no question
        client, server = (e.at.dst, e.at.src) if e.response else (e.at.src, e.at.dst)
        key = (client, server, e.id, e.qname)
        now = e.at.ts_ns
        row, start = open_.get(key, (None, 0))
        if row is None or abs(now - start) > MATCH_NS or (not e.response and row["answered"]):
            row = {
                "ts": now,
                "client": client,
                "server": server,
                "id": e.id,
                "qname": e.qname,
                "qtype": e.qtype,
                "answered": False,
                "rcode": None,
            }
            rows.append(row)
            open_[key] = (row, now)
        else:
            row["ts"] = min(now, int(row["ts"]))  # type: ignore[call-overload]
        if e.response and not row["answered"]:
            row["answered"], row["rcode"] = True, e.rcode
    columns: dict[str, list[object]] = {name: [] for name in TRANSACTION_COLUMNS}
    for row in rows:
        qname = str(row["qname"])
        parent, sub, tld = split_name(qname)
        labels = qname.split(".")
        first = labels[0]
        row.update(
            parent=parent,
            subdomain=sub,
            tld=tld,
            first_label=first,
            max_label_len=max(len(label) for label in labels),
            name_len=len(qname),
            entropy=entropy(first) if sub is not None and len(first) >= MIN_ENTROPY_LABEL else None,
            reverse=parent in REVERSE_ZONES,
        )
        for name in TRANSACTION_COLUMNS:
            columns[name].append(row[name])
    data: dict[str, object] = {}
    for name, dtype in TRANSACTION_COLUMNS.items():
        if name == "ts":
            data[name] = pd.to_datetime(
                pd.Series(columns[name], dtype="int64"), unit="ns", utc=True
            )
        else:
            data[name] = pd.Series(columns[name], dtype=dtype)
    return pd.DataFrame(data).sort_values("ts", kind="stable").reset_index(drop=True)


def peak_per_minute(ts: pd.Series) -> int:
    """Most queries inside any 60-second window (sliding, not clock minutes)."""
    if ts.empty:
        return 0
    t = np.sort(ts.to_numpy(dtype="datetime64[ns]").astype("int64"))
    ends = np.searchsorted(t, t + WINDOW_NS, side="left")
    return int((ends - np.arange(len(t))).max())


def hosts(tx: pd.DataFrame, min_responses: int = MIN_RESPONSES_FOR_RATE) -> pd.DataFrame:
    """Per client: queries, rates, NXDOMAIN rate and name statistics, busiest first."""
    rows = []
    for client, group in tx.groupby("client", observed=True):
        answered = int(group["answered"].sum())
        nxdomain = int((group["rcode"] == RCODE_NXDOMAIN).sum())
        span_min = (group["ts"].max() - group["ts"].min()).total_seconds() / 60
        rows.append(
            {
                "client": str(client),
                "queries": len(group),
                "peak_per_minute": peak_per_minute(group["ts"]),
                "mean_per_minute": len(group) / max(1.0, span_min),
                "answered": answered,
                "nxdomain": nxdomain,
                "nxdomain_rate": nxdomain / answered if answered >= min_responses else None,
                "unique_names": int(group["qname"].nunique()),
                "parents": int(group["parent"].nunique()),
                "max_label_len": int(group["max_label_len"].max()),
                "max_entropy": _max(group["entropy"]),
            }
        )
    table = pd.DataFrame(rows, columns=list(HOST_COLUMNS))
    table = table.astype(HOST_COLUMNS)
    return table.sort_values(
        ["queries", "client"], ascending=[False, True], kind="stable"
    ).reset_index(drop=True)


HOST_COLUMNS: dict[str, str] = {
    "client": "str",
    "queries": "int64",
    "peak_per_minute": "int64",
    "mean_per_minute": "float64",
    "answered": "int64",
    "nxdomain": "int64",
    "nxdomain_rate": "float64",  # NaN when fewer than min_responses answers
    "unique_names": "int64",
    "parents": "int64",
    "max_label_len": "int64",
    "max_entropy": "float64",
}

DOMAIN_COLUMNS: dict[str, str] = {
    "parent": "str",
    "queries": "int64",
    "unique_subdomains": "int64",
    "clients": "int64",
    "nxdomain": "int64",
    "max_label_len": "int64",
    "mean_name_len": "float64",
    "scored_labels": "int64",  # first labels long enough for entropy
    "mean_entropy": "float64",
    "max_entropy": "float64",
    "top_qtype": "str",
    "reverse": "bool",
}


def domains(tx: pd.DataFrame) -> pd.DataFrame:
    """Per parent domain: how many distinct names below it, and how random they look."""
    rows = []
    for parent, group in tx.groupby("parent"):
        scored = group["entropy"].dropna()
        qtypes = group["qtype"].dropna().astype(str)
        rows.append(
            {
                "parent": str(parent),
                "queries": len(group),
                "unique_subdomains": int(group.loc[group["subdomain"].notna(), "qname"].nunique()),
                "clients": int(group["client"].nunique()),
                "nxdomain": int((group["rcode"] == RCODE_NXDOMAIN).sum()),
                "max_label_len": int(group["max_label_len"].max()),
                "mean_name_len": float(group["name_len"].mean()),
                "scored_labels": len(scored),
                "mean_entropy": float(scored.mean()) if len(scored) else None,
                "max_entropy": float(scored.max()) if len(scored) else None,
                "top_qtype": qtypes.mode().iloc[0] if len(qtypes) else None,
                "reverse": bool(group["reverse"].iloc[0]),
            }
        )
    table = pd.DataFrame(rows, columns=list(DOMAIN_COLUMNS)).astype(DOMAIN_COLUMNS)
    return table.sort_values(
        ["unique_subdomains", "queries", "parent"], ascending=[False, False, True], kind="stable"
    ).reset_index(drop=True)


def tlds(tx: pd.DataFrame, rare: frozenset[str] | None = None) -> pd.DataFrame:
    """Queries per TLD, with a flag for TLDs on the rare list."""
    rare = default_rare_tlds() if rare is None else rare
    named = tx[tx["tld"].notna()]
    counts = named.groupby("tld", observed=True).agg(
        queries=("qname", "size"), names=("qname", "nunique"), clients=("client", "nunique")
    )
    table = counts.reset_index()
    table["tld"] = table["tld"].astype(str)
    table["rare"] = table["tld"].isin(rare)
    return table.sort_values(
        ["queries", "tld"], ascending=[False, True], kind="stable"
    ).reset_index(drop=True)


def _max(values: pd.Series) -> float | None:
    values = values.dropna()
    return float(values.max()) if len(values) else None


@dataclass
class DnsStats:
    transactions: pd.DataFrame
    hosts: pd.DataFrame
    domains: pd.DataFrame
    tlds: pd.DataFrame


def analyze(
    events: Iterable[DnsEvent],
    rare_tlds: frozenset[str] | None = None,
    min_responses: int = MIN_RESPONSES_FOR_RATE,
) -> DnsStats:
    tx = transactions(events)
    return DnsStats(
        transactions=tx,
        hosts=hosts(tx, min_responses),
        domains=domains(tx),
        tlds=tlds(tx, rare_tlds),
    )
