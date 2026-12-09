"""Cookie attribute checks on every Set-Cookie the page fetch received.

Cookies set by redirects count too: login and consent flows often set the
session cookie on a 302. Cookie values are never copied into evidence.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from webguard.checks.catalog import spec
from webguard.models import Finding, Observation, Severity

# Names that usually carry a session or credential. CSRF tokens are excluded:
# they are often meant to be read by JavaScript.
SESSION_LIKE = re.compile(r"sess|^sid$|[._-]sid$|auth|token|jwt|login|remember|identity", re.I)
_NOT_SESSION = re.compile(r"csrf|xsrf", re.I)


@dataclass
class Cookie:
    name: str
    url: str
    has_value: bool
    attrs: dict[str, str] = field(default_factory=dict)  # lowercased names

    @property
    def secure(self) -> bool:
        return "secure" in self.attrs

    @property
    def deleted(self) -> bool:
        """Clearing cookies (empty value or Max-Age<=0) are not worth reporting."""
        max_age = self.attrs.get("max-age", "")
        return not self.has_value or (max_age.lstrip("-").isdigit() and int(max_age) <= 0)

    @property
    def session_like(self) -> bool:
        return bool(SESSION_LIKE.search(self.name)) and not _NOT_SESSION.search(self.name)

    def describe(self) -> str:
        """name=*** plus attributes, never the value."""
        parts = [f"{self.name}=***"]
        parts += [f"{k}={v}" if v else k for k, v in self.attrs.items() if k != "expires"]
        return "; ".join(parts)


def parse_set_cookie(header: str, url: str) -> Cookie | None:
    first, _, rest = header.partition(";")
    name, eq, value = first.partition("=")
    name = name.strip()
    if not eq or not name:
        return None  # browsers ignore a nameless or "="-less first pair
    attrs: dict[str, str] = {}
    for part in rest.split(";"):
        key, _, val = part.partition("=")
        key = key.strip().lower()
        if key:
            attrs[key] = val.strip()
    return Cookie(name=name, url=url, has_value=bool(value.strip().strip('"')), attrs=attrs)


def collect(obs: Observation) -> list[Cookie]:
    """Cookies from every response of the page fetch; a later one with the same name wins."""
    found: dict[str, Cookie] = {}
    for hop in obs.page.chain:
        for header in hop.set_cookies:
            cookie = parse_set_cookie(header, hop.url)
            if cookie:
                found[cookie.name] = cookie
    if obs.page.response is not None:
        for header in obs.page.response.set_cookies:
            cookie = parse_set_cookie(header, obs.page.response.url)
            if cookie:
                found[cookie.name] = cookie
    return [c for c in found.values() if not c.deleted]


def _finding(
    finding_id: str,
    cookies: list[Cookie],
    *,
    severity: Severity | None = None,
    title: str | None = None,
) -> Finding:
    evidence = " | ".join(c.describe() for c in cookies)
    return spec(finding_id).finding(cookies[0].url, evidence, severity=severity, title=title)


def check(obs: Observation) -> list[Finding]:
    cookies = collect(obs)
    insecure = [c for c in cookies if c.url.startswith("https://") and not c.secure]
    readable = [c for c in cookies if c.session_like and "httponly" not in c.attrs]
    no_samesite = [c for c in cookies if "samesite" not in c.attrs]
    none_insecure = [
        c for c in cookies if c.attrs.get("samesite", "").lower() == "none" and not c.secure
    ]
    unprefixed = [
        c for c in cookies if c.session_like and not c.name.startswith(("__Host-", "__Secure-"))
    ]

    findings: list[Finding] = []
    if insecure:
        findings.append(_finding("WG-COOKIE-NO-SECURE", insecure))
    if readable:
        findings.append(_finding("WG-COOKIE-NO-HTTPONLY", readable))
    if no_samesite:
        findings.append(_finding("WG-COOKIE-NO-SAMESITE", no_samesite))
    if none_insecure:
        findings.append(
            _finding(
                "WG-COOKIE-NO-SAMESITE",
                none_insecure,
                severity=Severity.MEDIUM,
                title="SameSite=None cookie without Secure (browsers reject it)",
            )
        )
    if unprefixed:
        findings.append(_finding("WG-COOKIE-NO-PREFIX", unprefixed))
    return findings
