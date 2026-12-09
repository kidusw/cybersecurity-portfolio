"""The finding catalogue: every finding ID WebGuard can report.

IDs are stable (they end up in JSON and CI allow-lists) and never reused.
Checks create findings only through `spec(...).finding(...)`, so every
reported finding has a title, default severity, remediation and references.
The catalogue grows with each milestone; docs/design.md lists the full v1.0 set.
"""

from __future__ import annotations

from dataclasses import dataclass

from webguard.models import Finding, Reference, Severity

_ASVS_CHAPTERS = {
    "3": "0x12-V3-Web-Frontend-Security.md",
    "12": "0x21-V12-Secure-Communication.md",
    "13": "0x22-V13-Configuration.md",
    "16": "0x25-V16-Security-Logging-and-Error-Handling.md",
}
_ASVS_BASE = "https://github.com/OWASP/ASVS/blob/master/5.0/en/"

_TOP10 = {
    "A01": "Broken Access Control",
    "A02": "Security Misconfiguration",
    "A04": "Cryptographic Failures",
    "A10": "Mishandling of Exceptional Conditions",
}


def asvs(requirement: str) -> Reference:
    """OWASP ASVS 5.0.0 requirement, e.g. asvs("3.4.1")."""
    chapter = requirement.split(".", 1)[0]
    return Reference(
        standard="OWASP ASVS 5.0",
        id=requirement,
        url=_ASVS_BASE + _ASVS_CHAPTERS[chapter],
    )


def top10(category: str) -> Reference:
    """OWASP Top 10 2025 category, e.g. top10("A02")."""
    return Reference(standard="OWASP Top 10 2025", id=f"{category}:2025 {_TOP10[category]}")


@dataclass(frozen=True)
class Spec:
    id: str
    title: str
    severity: Severity
    category: str
    remediation: str
    references: tuple[Reference, ...]

    def finding(
        self,
        url: str,
        evidence: str,
        *,
        severity: Severity | None = None,
        title: str | None = None,
    ) -> Finding:
        """A finding for url. severity/title override the defaults for variants."""
        return Finding(
            id=self.id,
            title=title or self.title,
            severity=severity or self.severity,
            category=self.category,
            url=url,
            evidence=evidence[:512],
            remediation=self.remediation,
            references=self.references,
        )


_SPECS = (
    # --- headers: HSTS -------------------------------------------------------
    Spec(
        "WG-HSTS-MISSING",
        "Strict-Transport-Security header missing",
        Severity.HIGH,
        "headers",
        "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every "
        "HTTPS response, so browsers refuse to load the site over plain HTTP.",
        (asvs("3.4.1"), top10("A04")),
    ),
    Spec(
        "WG-HSTS-SHORT",
        "HSTS max-age shorter than one year",
        Severity.MEDIUM,
        "headers",
        "Set max-age to at least 31536000 (one year). A short or zero max-age lets "
        "the protection lapse between visits.",
        (asvs("3.4.1"), top10("A04")),
    ),
    Spec(
        "WG-HSTS-NO-SUBDOMAINS",
        "HSTS does not include subdomains",
        Severity.LOW,
        "headers",
        "Add includeSubDomains once every subdomain serves HTTPS, so a plain-HTTP "
        "subdomain cannot be used to set or steal cookies for the parent domain.",
        (asvs("3.4.1"), top10("A04")),
    ),
    # --- headers: CSP --------------------------------------------------------
    Spec(
        "WG-CSP-MISSING",
        "Content-Security-Policy missing",
        Severity.HIGH,
        "headers",
        "Send a Content-Security-Policy that restricts scripts, for example "
        "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'self'. "
        "Start with Content-Security-Policy-Report-Only to find what breaks.",
        (asvs("3.4.3"), top10("A02")),
    ),
    Spec(
        "WG-CSP-NO-SCRIPT-SRC",
        "CSP does not restrict scripts",
        Severity.MEDIUM,
        "headers",
        "Add script-src (or default-src) to the policy; without it the CSP gives no "
        "protection against injected scripts.",
        (asvs("3.4.3"), top10("A02")),
    ),
    Spec(
        "WG-CSP-UNSAFE-INLINE",
        "CSP allows inline scripts ('unsafe-inline')",
        Severity.MEDIUM,
        "headers",
        "Remove 'unsafe-inline' from script-src. Move inline scripts to files, or "
        "allow specific ones with a per-response nonce ('nonce-...') or a hash ('sha256-...').",
        (asvs("3.4.3"), top10("A02")),
    ),
    Spec(
        "WG-CSP-UNSAFE-EVAL",
        "CSP allows eval() ('unsafe-eval')",
        Severity.MEDIUM,
        "headers",
        "Remove 'unsafe-eval' from script-src and replace eval(), new Function() and "
        "string arguments to setTimeout() in the application code.",
        (asvs("3.4.3"), top10("A02")),
    ),
    Spec(
        "WG-CSP-WILDCARD",
        "CSP allows scripts from any host or scheme",
        Severity.MEDIUM,
        "headers",
        "Replace *, http:, https:, data: and blob: in script-src with 'self', specific "
        "hosts, or nonces with 'strict-dynamic'.",
        (asvs("3.4.3"), top10("A02")),
    ),
    Spec(
        "WG-CSP-NO-OBJECT-SRC",
        "CSP does not block plugins (object-src)",
        Severity.LOW,
        "headers",
        "Add object-src 'none' so <object> and <embed> cannot load plugin content.",
        (asvs("3.4.3"), top10("A02")),
    ),
    Spec(
        "WG-CSP-NO-BASE-URI",
        "CSP does not restrict <base> (base-uri)",
        Severity.LOW,
        "headers",
        "Add base-uri 'none' (or 'self') so an injected <base> tag cannot redirect "
        "relative script URLs to another host.",
        (asvs("3.4.3"), top10("A02")),
    ),
    # --- headers: others -----------------------------------------------------
    Spec(
        "WG-XCTO-MISSING",
        "X-Content-Type-Options: nosniff missing",
        Severity.LOW,
        "headers",
        "Send X-Content-Type-Options: nosniff on every response so browsers do not "
        "guess content types (e.g. run an uploaded text file as script).",
        (asvs("3.4.4"), top10("A02")),
    ),
    Spec(
        "WG-FRAMING",
        "Page can be framed by other sites (clickjacking)",
        Severity.MEDIUM,
        "headers",
        "Send Content-Security-Policy: frame-ancestors 'none' (or 'self'). "
        "X-Frame-Options is obsolete and should only be kept as a fallback.",
        (asvs("3.4.6"), top10("A02")),
    ),
    Spec(
        "WG-REFERRER-POLICY",
        "Referrer-Policy missing or leaky",
        Severity.LOW,
        "headers",
        "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer) so full "
        "URLs, which can contain tokens or personal data, are not sent to other sites.",
        (asvs("3.4.5"), top10("A02")),
    ),
    Spec(
        "WG-PERMISSIONS-POLICY",
        "Permissions-Policy missing",
        Severity.INFO,
        "headers",
        "Send a Permissions-Policy that turns off browser features the site does not "
        "use, e.g. camera=(), microphone=(), geolocation=(). Not an ASVS requirement; "
        "it limits what injected or third-party code can do.",
        (top10("A02"),),
    ),
)

CATALOG: dict[str, Spec] = {s.id: s for s in _SPECS}


def spec(finding_id: str) -> Spec:
    return CATALOG[finding_id]
