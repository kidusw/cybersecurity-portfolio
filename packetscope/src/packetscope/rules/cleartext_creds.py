"""PS-CLEARTEXT-CREDS: credentials sent without encryption.

Anyone on the path (shared Wi-Fi, a compromised switch, this capture) can
read them. Found from the events extract.py records, which were masked
before they were stored, so the finding shows what kind of credential and
to where, never the secret itself:

- HTTP Authorization: Basic (username masked as ad***), or another scheme
  such as a Bearer token;
- HTTP requests with password-like query or form fields (names only);
- FTP logins: USER and PASS (anonymous FTP is not reported).

One finding per (client, server, port, kind), counting occurrences.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import pandas as pd

from packetscope.analysis import Analysis
from packetscope.extract import ANONYMOUS_USERS, Endpoints
from packetscope.models import Finding
from packetscope.rules.common import Rule, cwe, endpoint, iso, times
from packetscope.rules.config import CleartextCredsConfig


@dataclass
class _Seen:
    first: Endpoints
    count: int = 0
    details: list[str] = field(default_factory=list)
    hosts: set[str] = field(default_factory=set)
    last_ts: int = 0


KINDS = {
    "http-basic": "HTTP Basic credentials",
    "http-auth": "an HTTP Authorization token",
    "http-field": "password-like form or query fields",
    "ftp-login": "an FTP username and password",
}


def check(analysis: Analysis, config: CleartextCredsConfig) -> list[Finding]:
    seen: dict[tuple[str, str, int, str], _Seen] = {}

    def note(at: Endpoints, kind: str, detail: str, host: str | None = None) -> None:
        entry = seen.setdefault((at.src, at.dst, at.dport, kind), _Seen(at))
        entry.count += 1
        entry.last_ts = max(entry.last_ts, at.ts_ns)
        if detail not in entry.details and len(entry.details) < 10:
            entry.details.append(detail)
        if host:
            entry.hosts.add(host)

    for request in analysis.events.http:
        if request.auth_scheme is not None:
            basic = request.auth_scheme.lower() == "basic"
            if (basic and config.http_basic) or (not basic and config.http_other_auth):
                kind = "http-basic" if basic else "http-auth"
                detail = f"{request.auth_scheme} {request.credential}"
                note(request.at, kind, detail, request.host)
        if request.secret_fields and config.http_secret_fields:
            detail = f"{request.method} {request.path}: {', '.join(request.secret_fields)}"
            note(request.at, "http-field", detail, request.host)

    if config.ftp:
        users: dict[tuple[str, str, int, int], str] = {}
        for command in analysis.events.ftp:
            key = (command.at.src, command.at.dst, command.at.dport, command.at.sport)
            if command.command == "USER" and command.argument:
                users[key] = command.argument
            elif command.command == "PASS":
                user = users.get(key, "(not captured)")
                if user.lower() in ANONYMOUS_USERS:
                    continue
                note(command.at, "ftp-login", f"USER {user} / PASS ****")

    findings = []
    for (client, server, port, kind), entry in seen.items():
        hosts = sorted(entry.hosts)
        label = f" ({', '.join(hosts[:3])})" if hosts else ""
        findings.append(
            RULE.finding(
                config,
                f"{client} sent {KINDS[kind]} to {endpoint(server, port)}{label} "
                f"without encryption, "
                f"{times(entry.count)}: {'; '.join(entry.details)}. Anyone who can see "
                f"this traffic can read them; the values are masked in this report.",
                {
                    "kind": kind,
                    "client": client,
                    "server": server,
                    "port": port,
                    "hosts": hosts,
                    "count": entry.count,
                    "masked": entry.details,
                    "first_seen": iso(pd.Timestamp(entry.first.ts_ns, unit="ns", tz="UTC")),
                    "last_seen": iso(pd.Timestamp(entry.last_ts, unit="ns", tz="UTC")),
                },
            )
        )
    return findings


RULE = Rule(
    id="PS-CLEARTEXT-CREDS",
    key="cleartext_creds",
    title="Credentials sent in cleartext",
    detects=(
        "Usernames, passwords or tokens sent without encryption: HTTP Basic or other "
        "Authorization headers, password-like form fields, FTP logins. Reported masked."
    ),
    references=(cwe(319),),
    check=check,
    evidence={
        "kind": "`http-basic`, `http-auth`, `http-field` or `ftp-login`",
        "client, server, port": "who sent them to where",
        "hosts": "HTTP Host headers seen",
        "count": "how many times",
        "masked": "what was sent, masked (`Basic ad***:****`, `USER ad*** / PASS ****`)",
        "first_seen, last_seen": "first and last time",
    },
    module_doc=__doc__,
)
