"""Information disclosure: version headers, directory listings and verbose errors.

Only responses WebGuard already fetched are examined (the page, the random
missing page and the exposure probes); nothing extra is requested to look
for these.
"""

from __future__ import annotations

import re

from webguard.checks.catalog import spec
from webguard.fetch import excerpt
from webguard.models import Finding, HTTPResponse, Observation, Severity

_VERSION = re.compile(r"\d+\.\d+")
_POWERED_BY = ("x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator")

# Autoindex pages: Apache/nginx ("Index of /"), Python http.server, IIS, Tomcat, lighttpd.
_LISTING = re.compile(
    r"<title>\s*Index of /"
    r"|<h1>\s*Index of /"
    r"|<title>\s*Directory listing for /"
    r"|\[To Parent Directory\]"
    r"|<title>\s*Directory Listing For /",
    re.IGNORECASE,
)

# (framework, pattern) pairs that only appear in debug pages and stack traces.
_ERROR_SIGNATURES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python traceback", re.compile(r"Traceback \(most recent call last\)")),
    (
        "Django debug page",
        re.compile(r"You're seeing this error because you have\s*<code>DEBUG = True"),
    ),
    ("Werkzeug debugger", re.compile(r"Werkzeug Debugger|werkzeug\.exceptions")),
    ("Java stack trace", re.compile(r"\bat [\w$.]+\([\w$]+\.java:\d+\)")),
    ("Java exception", re.compile(r"\bjava\.(?:lang|io|sql|util)\.[A-Za-z]+(?:Exception|Error)\b")),
    ("ASP.NET error page", re.compile(r"Server Error in '[^']*' Application")),
    (".NET stack trace", re.compile(r"\bat [\w.<>`]+\(.*\) in [A-Za-z]:\\.+:line \d+")),
    (
        "PHP error",
        re.compile(r"<b>(?:Fatal error|Parse error|Warning|Notice)</b>:.+ on line <b>\d+</b>"),
    ),
    ("Laravel / Whoops", re.compile(r"Whoops, looks like something went wrong|Illuminate\\[A-Z]")),
    ("Ruby on Rails", re.compile(r"Action Controller: Exception caught")),
    (
        "Node.js stack trace",
        re.compile(r"\bat [\w.<>]+ \((?:/|[A-Za-z]:\\)[^)]+\.(?:js|ts):\d+:\d+\)"),
    ),
    ("SQL error", re.compile(r"You have an error in your SQL syntax|\bORA-\d{5}\b|SQLSTATE\[")),
)


def _responses(obs: Observation) -> list[HTTPResponse]:
    fetches = [obs.page, obs.missing_page, *obs.probes.values()]
    return [f.response for f in fetches if f is not None and f.response is not None]


def check(obs: Observation) -> list[Finding]:
    page = obs.page.response
    if page is None:
        return []
    responses = _responses(obs)
    findings: list[Finding] = []
    findings += check_server(responses)
    findings += check_powered_by(responses)
    findings += check_listing(responses)
    findings += check_errors(responses)
    return findings


def check_server(responses: list[HTTPResponse]) -> list[Finding]:
    seen: dict[str, str] = {}  # header value -> URL where first seen
    for resp in responses:
        value = resp.header("server")
        if value and value not in seen:
            seen[value] = resp.url
    if not seen:
        return []
    with_version = {v: url for v, url in seen.items() if _VERSION.search(v)}
    if with_version:
        value, url = next(iter(with_version.items()))
        return [spec("WG-SERVER-VERSION").finding(url, f"Server: {value}")]
    value, url = next(iter(seen.items()))
    return [
        spec("WG-SERVER-VERSION").finding(
            url,
            f"Server: {value}",
            severity=Severity.INFO,
            title="Server header names the software (no version)",
        )
    ]


def check_powered_by(responses: list[HTTPResponse]) -> list[Finding]:
    found: dict[str, str] = {}
    url = ""
    for resp in responses:
        for name in _POWERED_BY:
            value = resp.header(name)
            if value and name not in found:
                found[name] = value
                url = url or resp.url
    if not found:
        return []
    evidence = "; ".join(f"{name}: {value}" for name, value in found.items())
    return [spec("WG-POWERED-BY").finding(url, evidence)]


def _text(resp: HTTPResponse) -> str:
    return resp.body.decode("utf-8", errors="replace")


def check_listing(responses: list[HTTPResponse]) -> list[Finding]:
    for resp in responses:
        if resp.status != 200:
            continue
        match = _LISTING.search(_text(resp))
        if match:
            return [
                spec("WG-DIRECTORY-LISTING").finding(
                    resp.url, f"autoindex page: {excerpt(match.group(0).encode())}"
                )
            ]
    return []


def check_errors(responses: list[HTTPResponse]) -> list[Finding]:
    for resp in responses:
        text = _text(resp)
        for framework, pattern in _ERROR_SIGNATURES:
            match = pattern.search(text)
            if match:
                start = max(match.start() - 40, 0)
                snippet = excerpt(text[start : match.end() + 80].encode(), limit=200)
                return [
                    spec("WG-VERBOSE-ERROR").finding(
                        resp.url, f"{framework} in a {resp.status} response: {snippet}"
                    )
                ]
    return []
