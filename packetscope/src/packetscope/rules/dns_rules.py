"""The DNS rules, built on the statistics in dns.py.

PS-DNS-BURST: one host making DNS queries much faster than a person or an
ordinary application does.

PS-DNS-TUNNEL: data carried in DNS names. Tunneling tools (iodine, dnscat2,
DNS-based C2) encode data into many distinct, long, random-looking labels
under one domain they control. The rule wants many distinct names under one
parent, and then either:

- high entropy on its own (default 4.0 bits per character): base32 and
  base64 data score 4.4 to 4.7, readable hostnames 3.0 to 3.7; or
- very long labels (default 40+ characters) with moderate entropy (3.5):
  hex-encoded data scores only 3.6 to 3.8, as low as some readable names,
  but readable labels are rarely that long.

Many distinct readable names under one parent (a CDN, a mail service) are
normal and do not reach either path.

PS-DNS-NXDOMAIN: most of a host's lookups failing. Malware with a domain
generation algorithm (DGA) tries many generated names until one resolves,
so almost all of its lookups come back NXDOMAIN. A misconfigured search
domain does the same, which the explanation says.
"""

from __future__ import annotations

from packetscope.analysis import Analysis
from packetscope.models import Finding
from packetscope.rules.common import Rule, address_key, attack, plural
from packetscope.rules.config import DnsBurstConfig, DnsNxdomainConfig, DnsTunnelConfig


def check_burst(analysis: Analysis, config: DnsBurstConfig) -> list[Finding]:
    hosts = analysis.dns.hosts
    findings = []
    for row in hosts[hosts["peak_per_minute"] >= config.min_per_minute].to_dict("records"):
        findings.append(
            BURST.finding(
                config,
                f"{row['client']} sent {row['peak_per_minute']:,} DNS queries within one minute "
                f"(threshold {config.min_per_minute}); {row['queries']:,} in total for "
                f"{plural(int(row['unique_names']), 'distinct name')}.",
                {
                    "client": str(row["client"]),
                    "peak_per_minute": int(row["peak_per_minute"]),
                    "queries": int(row["queries"]),
                    "unique_names": int(row["unique_names"]),
                },
            )
        )
    return findings


def check_tunnel(analysis: Analysis, config: DnsTunnelConfig) -> list[Finding]:
    domains = analysis.dns.domains
    candidates = domains[
        ~domains["reverse"]
        & (domains["unique_subdomains"] >= config.min_names)
        & ~domains["parent"].isin(config.allow_domains)
    ]
    findings = []
    for row in candidates.to_dict("records"):
        entropy = float(row["mean_entropy"])
        if entropy != entropy:  # NaN: no label long enough to score
            continue
        long_labels = row["max_label_len"] >= config.min_label_len
        if entropy >= config.min_entropy:
            reason = (
                f"their first labels average {entropy:.2f} bits of entropy per character "
                f"(threshold {config.min_entropy})"
            )
        elif long_labels and entropy >= config.min_long_label_entropy:
            reason = (
                f"labels run to {row['max_label_len']} characters (threshold "
                f"{config.min_label_len}; DNS allows 63) with {entropy:.2f} bits of entropy "
                f"per character (threshold {config.min_long_label_entropy})"
            )
        else:
            continue
        clients = analysis.dns.transactions
        asked = clients.loc[clients["parent"] == row["parent"], "client"].unique()
        who = sorted((str(c) for c in asked), key=address_key)
        findings.append(
            TUNNEL.finding(
                config,
                f"{plural(int(row['unique_subdomains']), 'distinct name')} were looked up under "
                f"{row['parent']} by {', '.join(who[:5])}{' and others' if len(who) > 5 else ''}, "
                f"and {reason}. Data encoded into DNS names looks like this. "
                f"Most common query type: {row['top_qtype']}.",
                {
                    "domain": str(row["parent"]),
                    "distinct_names": int(row["unique_subdomains"]),
                    "queries": int(row["queries"]),
                    "clients": who[:20],
                    "mean_entropy": round(entropy, 3),
                    "max_label_len": int(row["max_label_len"]),
                    "top_qtype": row["top_qtype"],
                },
            )
        )
    return findings


def check_nxdomain(analysis: Analysis, config: DnsNxdomainConfig) -> list[Finding]:
    hosts = analysis.dns.hosts
    candidates = hosts[hosts["answered"] >= config.min_answered]
    findings = []
    for row in candidates.to_dict("records"):
        rate = row["nxdomain"] / row["answered"]
        if rate < config.min_rate:
            continue
        tx = analysis.dns.transactions
        failed = tx[(tx["client"] == row["client"]) & (tx["rcode"] == 3)]
        examples = failed["qname"].drop_duplicates().head(5).tolist()
        findings.append(
            NXDOMAIN.finding(
                config,
                f"{row['nxdomain']:,} of {row['client']}'s {row['answered']:,} answered "
                f"DNS lookups "
                f"({rate:.0%}) were for names that do not exist (threshold {config.min_rate:.0%} "
                f"of at least {config.min_answered}), across "
                f"{plural(int(row['parents']), 'domain')}. "
                f"Malware with a domain generation algorithm looks like this; so does a "
                f"misconfigured search domain. Examples: {', '.join(examples)}.",
                {
                    "client": str(row["client"]),
                    "nxdomain": int(row["nxdomain"]),
                    "answered": int(row["answered"]),
                    "rate": round(rate, 4),
                    "domains": int(row["parents"]),
                    "examples": examples,
                },
            )
        )
    return findings


BURST = Rule(
    id="PS-DNS-BURST",
    key="dns_burst",
    title="DNS query burst",
    detects="A host sending DNS queries far faster than normal within one minute.",
    references=(attack("T1071.004"),),
    check=check_burst,
    evidence={
        "client": "the querying host",
        "peak_per_minute": "most queries inside any 60 s",
        "queries, unique_names": "its queries and distinct names in the whole capture",
    },
    module_doc=__doc__,
)
TUNNEL = Rule(
    id="PS-DNS-TUNNEL",
    key="dns_tunnel",
    title="Possible DNS tunneling",
    detects=(
        "Many distinct names under one domain whose labels are long or random-looking, the "
        "shape of data encoded into DNS queries."
    ),
    references=(attack("T1071.004"), attack("T1048")),
    check=check_tunnel,
    evidence={
        "domain": "the parent domain",
        "distinct_names, queries": "distinct names below it, and lookups",
        "clients": "who looked them up (up to 20)",
        "mean_entropy": "mean bits per character of first labels of 16+ characters",
        "max_label_len": "longest label",
        "top_qtype": "most common query type",
    },
    module_doc=__doc__,
)
NXDOMAIN = Rule(
    id="PS-DNS-NXDOMAIN",
    key="dns_nxdomain",
    title="Most DNS lookups fail (possible DGA)",
    detects=(
        "A host whose DNS lookups mostly return NXDOMAIN, as malware cycling through "
        "generated domain names does."
    ),
    references=(attack("T1568.002"),),
    check=check_nxdomain,
    evidence={
        "client": "the querying host",
        "nxdomain, answered, rate": "failed lookups, answered lookups, and the share",
        "domains": "distinct parent domains it looked up",
        "examples": "up to 5 names that do not exist",
    },
    module_doc=__doc__,
)
