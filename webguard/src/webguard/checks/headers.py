"""Security header checks on the final response of the page fetch.

Every function takes the response WebGuard ended up with (the final page, or
the redirect it declined to follow) and returns findings. Pure functions:
no network, so each rule is tested with plain header fixtures.
"""

from __future__ import annotations

import re

from bs4 import BeautifulSoup

from webguard.checks import csp
from webguard.checks.catalog import spec
from webguard.models import Finding, HTTPResponse, Observation, Severity

HSTS_MIN_MAX_AGE = 31_536_000  # one year, ASVS 5.0 3.4.1

_MAX_AGE = re.compile(r'^max-age\s*=\s*"?(\d+)"?$', re.IGNORECASE)
_LEAKY_REFERRER = {
    "unsafe-url": Severity.MEDIUM,  # full URL to every origin, even over HTTP
    "no-referrer-when-downgrade": Severity.LOW,  # full URL to every HTTPS origin
}
_REFERRER_TOKENS = {
    "no-referrer",
    "no-referrer-when-downgrade",
    "same-origin",
    "origin",
    "strict-origin",
    "origin-when-cross-origin",
    "strict-origin-when-cross-origin",
    "unsafe-url",
}


def check(obs: Observation) -> list[Finding]:
    response = obs.page.response
    if response is None:
        return []
    meta = meta_tags(response)
    findings: list[Finding] = []
    findings += check_hsts(response)
    findings += check_csp(response, meta.csp)
    findings += check_xcto(response)
    findings += check_framing(response)
    findings += check_referrer_policy(response, meta.referrer)
    findings += check_permissions_policy(response)
    return findings


# --- HSTS ---------------------------------------------------------------------


def check_hsts(response: HTTPResponse) -> list[Finding]:
    if not response.url.startswith("https://"):
        return []  # HSTS is ignored over HTTP; plain HTTP is the transport check's job
    value = response.header("strict-transport-security")  # browsers use the first one
    if value is None:
        return [
            spec("WG-HSTS-MISSING").finding(response.url, "no Strict-Transport-Security header")
        ]

    directives = [d.strip() for d in value.split(";") if d.strip()]
    max_age: int | None = None
    for directive in directives:
        match = _MAX_AGE.match(directive)
        if match:
            max_age = int(match.group(1))
            break
    evidence = f"Strict-Transport-Security: {value}"

    findings: list[Finding] = []
    if max_age is None:
        findings.append(
            spec("WG-HSTS-SHORT").finding(
                response.url,
                evidence,
                severity=Severity.HIGH,
                title="HSTS header has no valid max-age (browsers ignore it)",
            )
        )
    elif max_age < HSTS_MIN_MAX_AGE:
        findings.append(spec("WG-HSTS-SHORT").finding(response.url, evidence))
    if not any(d.lower() == "includesubdomains" for d in directives):
        findings.append(spec("WG-HSTS-NO-SUBDOMAINS").finding(response.url, evidence))
    return findings


# --- CSP ----------------------------------------------------------------------


def check_csp(response: HTTPResponse, meta_policies: list[str]) -> list[Finding]:
    url = response.url
    policies = [
        p for v in response.header_all("content-security-policy") for p in csp.parse_header(v)
    ]
    policies += [csp.parse_policy(m, from_meta=True) for m in meta_policies]

    if not policies:
        report_only = response.header("content-security-policy-report-only")
        evidence = "no Content-Security-Policy header or <meta> policy"
        if report_only:
            evidence += (
                f"; only Content-Security-Policy-Report-Only, which blocks nothing: {report_only}"
            )
        return [spec("WG-CSP-MISSING").finding(url, evidence)]

    evidence = " | ".join(p.text for p in policies)
    if all(p.script_sources() is None for p in policies):
        # No policy restricts scripts at all; the finer script checks would only repeat this.
        findings = [spec("WG-CSP-NO-SCRIPT-SRC").finding(url, evidence)]
    else:
        findings = []
        if all(csp.allows_inline_script(p) for p in policies):
            findings.append(spec("WG-CSP-UNSAFE-INLINE").finding(url, evidence))
        if all(csp.allows_eval(p) for p in policies):
            findings.append(spec("WG-CSP-UNSAFE-EVAL").finding(url, evidence))
        broad = [csp.broad_script_sources(p) for p in policies]
        if all(broad):
            sources = sorted({s for b in broad for s in b})
            findings.append(
                spec("WG-CSP-WILDCARD").finding(
                    url, f"script sources {' '.join(sources)}: {evidence}"
                )
            )
    if not any(csp.blocks_objects(p) for p in policies):
        findings.append(spec("WG-CSP-NO-OBJECT-SRC").finding(url, evidence))
    if not any(csp.restricts_base(p) for p in policies):
        findings.append(spec("WG-CSP-NO-BASE-URI").finding(url, evidence))
    return findings


# --- X-Content-Type-Options ------------------------------------------------------


def check_xcto(response: HTTPResponse) -> list[Finding]:
    value = response.header("x-content-type-options")
    if value is not None and value.strip().lower() == "nosniff":
        return []
    evidence = (
        "no X-Content-Type-Options header"
        if value is None
        else f"X-Content-Type-Options: {value} (only 'nosniff' is valid)"
    )
    return [spec("WG-XCTO-MISSING").finding(response.url, evidence)]


# --- Framing --------------------------------------------------------------------


def check_framing(response: HTTPResponse) -> list[Finding]:
    """frame-ancestors (header only; ignored in <meta>) is the control; XFO a fallback."""
    url = response.url
    ancestors: list[tuple[str, ...]] = []
    for value in response.header_all("content-security-policy"):
        for policy in csp.parse_header(value):
            sources = policy.get("frame-ancestors")
            if sources is not None:
                ancestors.append(sources)
    if ancestors:
        # Several policies: framing is allowed only if all of them allow it.
        if all("*" in s or "https:" in s or "http:" in s for s in ancestors):
            shown = "; ".join("frame-ancestors " + " ".join(s) for s in ancestors)
            return [spec("WG-FRAMING").finding(url, f"{shown} allows any site to frame the page")]
        return []

    xfo = (response.header("x-frame-options") or "").strip().upper()
    if xfo in ("DENY", "SAMEORIGIN"):
        return [
            spec("WG-FRAMING").finding(
                url,
                f"X-Frame-Options: {xfo} without CSP frame-ancestors",
                severity=Severity.INFO,
                title="Framing protection relies only on obsolete X-Frame-Options",
            )
        ]
    evidence = "no CSP frame-ancestors and no X-Frame-Options"
    if xfo:
        evidence = f"no CSP frame-ancestors; X-Frame-Options: {xfo} is not supported by browsers"
    return [spec("WG-FRAMING").finding(url, evidence)]


# --- Referrer-Policy ------------------------------------------------------------


def effective_referrer_policy(values: list[str]) -> str | None:
    """The browser uses the last token it recognises across all values."""
    chosen: str | None = None
    for value in values:
        for token in value.split(","):
            token = token.strip().lower()
            if token in _REFERRER_TOKENS:
                chosen = token
    return chosen


def check_referrer_policy(response: HTTPResponse, meta_referrer: list[str]) -> list[Finding]:
    url = response.url
    header_values = response.header_all("referrer-policy")
    policy = effective_referrer_policy(header_values + meta_referrer)
    if policy is None:
        evidence = "no Referrer-Policy header or <meta name=referrer>"
        if header_values:
            evidence = f"Referrer-Policy: {', '.join(header_values)} (no valid policy)"
        return [
            spec("WG-REFERRER-POLICY").finding(
                url,
                evidence + "; browsers fall back to strict-origin-when-cross-origin",
                title="Referrer-Policy missing",
            )
        ]
    if policy in _LEAKY_REFERRER:
        return [
            spec("WG-REFERRER-POLICY").finding(
                url,
                f"effective Referrer-Policy: {policy}",
                severity=_LEAKY_REFERRER[policy],
                title=f"Referrer-Policy {policy} leaks full URLs to other sites",
            )
        ]
    return []


# --- Permissions-Policy -----------------------------------------------------------


def check_permissions_policy(response: HTTPResponse) -> list[Finding]:
    if response.header("permissions-policy") is not None:
        return []
    evidence = "no Permissions-Policy header"
    if response.header("feature-policy") is not None:
        evidence += "; only the deprecated Feature-Policy header"
    return [spec("WG-PERMISSIONS-POLICY").finding(response.url, evidence)]


# --- <meta> tags ------------------------------------------------------------------


class Meta:
    def __init__(self) -> None:
        self.csp: list[str] = []
        self.referrer: list[str] = []


def meta_tags(response: HTTPResponse) -> Meta:
    """CSP and referrer <meta> tags from an HTML body (browsers honour them in <head>)."""
    meta = Meta()
    content_type = (response.header("content-type") or "").lower()
    if "html" not in content_type or not response.body:
        return meta
    soup = BeautifulSoup(response.body, "html.parser")
    scope = soup.head or soup
    for tag in scope.find_all("meta"):
        content = tag.get("content")
        if not isinstance(content, str):
            continue
        http_equiv = tag.get("http-equiv")
        name = tag.get("name")
        if isinstance(http_equiv, str) and http_equiv.lower() == "content-security-policy":
            meta.csp.append(content)
        elif isinstance(name, str) and name.lower() == "referrer":
            meta.referrer.append(content)
    return meta
