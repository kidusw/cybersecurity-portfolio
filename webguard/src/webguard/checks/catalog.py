"""The finding catalogue: every finding ID WebGuard can report.

IDs are stable (they end up in JSON and CI allow-lists) and never reused.
Checks create findings only through `spec(...).finding(...)`, so every
reported finding has a title, default severity, remediation and references.
The catalogue grows with each milestone; docs/design.md lists the full v1.0 set.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from webguard.models import Finding, Reference, Severity
from webguard.remediation import fixes_for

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
    note: str = ""
    """Caveat about the references, e.g. when ASVS has no exact requirement."""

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
            fixes=fixes_for(self.id),
        )


_SPECS: tuple[Spec, ...] = (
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
    # --- cookies --------------------------------------------------------------
    Spec(
        "WG-COOKIE-NO-SECURE",
        "Cookie sent over HTTPS without the Secure flag",
        Severity.MEDIUM,
        "cookies",
        "Add the Secure attribute to every cookie set by an HTTPS site, so the browser "
        "never sends it over plain HTTP where it can be read or changed in transit.",
        (asvs("3.3.1"), top10("A04")),
    ),
    Spec(
        "WG-COOKIE-NO-HTTPONLY",
        "Session-like cookie readable by JavaScript (no HttpOnly)",
        Severity.MEDIUM,
        "cookies",
        "Add HttpOnly to session and authentication cookies so injected scripts cannot "
        "read and steal them.",
        (asvs("3.3.4"), top10("A02")),
    ),
    Spec(
        "WG-COOKIE-NO-SAMESITE",
        "Cookie without a SameSite attribute",
        Severity.LOW,
        "cookies",
        "Set SameSite=Lax (or Strict) on cookies, so they are not sent with cross-site "
        "requests that could trigger actions on the user's behalf (CSRF). SameSite=None "
        "is only valid together with Secure.",
        (asvs("3.3.2"), top10("A01")),
    ),
    Spec(
        "WG-COOKIE-NO-PREFIX",
        "Session-like cookie without a __Host- or __Secure- prefix",
        Severity.INFO,
        "cookies",
        "Name session cookies __Host-<name> (with Secure, Path=/ and no Domain), so "
        "browsers refuse to let a subdomain or plain-HTTP page overwrite them.",
        (asvs("3.3.3"), top10("A02")),
    ),
    # --- transport -----------------------------------------------------------
    Spec(
        "WG-NO-HTTPS",
        "Site is not available over HTTPS",
        Severity.CRITICAL,
        "transport",
        "Serve the site over HTTPS with a certificate from a trusted CA (e.g. Let's "
        "Encrypt), then redirect all HTTP requests to HTTPS and enable HSTS.",
        (asvs("12.2.1"), top10("A04")),
    ),
    Spec(
        "WG-NO-HTTPS-REDIRECT",
        "Plain HTTP is served instead of redirecting to HTTPS",
        Severity.HIGH,
        "transport",
        "Answer every http:// request with a 301 redirect to the same https:// URL, and "
        "send HSTS on HTTPS so browsers stop using HTTP at all.",
        (asvs("12.2.1"), top10("A04")),
    ),
    # --- TLS -------------------------------------------------------------------
    Spec(
        "WG-TLS-EXPIRED",
        "TLS certificate has expired",
        Severity.CRITICAL,
        "tls",
        "Renew the certificate now and automate renewal (e.g. ACME / certbot) so it "
        "cannot lapse again.",
        (asvs("12.2.2"), top10("A04")),
    ),
    Spec(
        "WG-TLS-NOT-YET-VALID",
        "TLS certificate is not valid yet",
        Severity.HIGH,
        "tls",
        "Check the server clock and the certificate's notBefore date; reissue the "
        "certificate if it was dated in the future.",
        (asvs("12.2.2"), top10("A04")),
    ),
    Spec(
        "WG-TLS-EXPIRING-SOON",
        "TLS certificate expires within 30 days",
        Severity.LOW,
        "tls",
        "Renew the certificate before it expires, and automate renewal.",
        (asvs("12.2.2"), top10("A04")),
    ),
    Spec(
        "WG-TLS-HOSTNAME-MISMATCH",
        "TLS certificate does not cover this hostname",
        Severity.HIGH,
        "tls",
        "Issue a certificate whose Subject Alternative Names include this hostname "
        "(browsers ignore the Common Name).",
        (asvs("12.2.2"), top10("A04")),
    ),
    Spec(
        "WG-TLS-UNTRUSTED",
        "TLS certificate chain is not trusted",
        Severity.HIGH,
        "tls",
        "Use a certificate from a publicly trusted CA and configure the server to send "
        "the full chain (leaf plus intermediates).",
        (asvs("12.2.2"), top10("A04")),
    ),
    Spec(
        "WG-TLS-SELF-SIGNED",
        "TLS certificate is self-signed",
        Severity.HIGH,
        "tls",
        "Replace the self-signed certificate with one from a publicly trusted CA "
        "(e.g. Let's Encrypt). Self-signed certificates teach users to click through "
        "warnings.",
        (asvs("12.2.2"), top10("A04")),
    ),
    Spec(
        "WG-TLS-LEGACY-PROTOCOL",
        "Server accepts TLS 1.0 or TLS 1.1",
        Severity.MEDIUM,
        "tls",
        "Disable TLS 1.0 and 1.1 and allow only TLS 1.2 and 1.3.",
        (asvs("12.1.1"), top10("A04")),
    ),
    Spec(
        "WG-TLS-WEAK-KEY",
        "TLS certificate key is too small",
        Severity.MEDIUM,
        "tls",
        "Reissue the certificate with an RSA key of at least 2048 bits or an ECDSA "
        "P-256 (or larger) key.",
        (asvs("12.1.2"), top10("A04")),
    ),
    Spec(
        "WG-TLS-WEAK-SIGNATURE",
        "TLS certificate signed with SHA-1 or MD5",
        Severity.MEDIUM,
        "tls",
        "Reissue the certificate with a SHA-256 (or stronger) signature.",
        (asvs("12.1.2"), top10("A04")),
    ),
    # --- disclosure ------------------------------------------------------------
    Spec(
        "WG-SERVER-VERSION",
        "Server header reveals the software version",
        Severity.LOW,
        "disclosure",
        "Stop advertising versions (nginx: server_tokens off; Apache: ServerTokens Prod "
        "and ServerSignature Off), so attackers cannot match the server to known CVEs "
        "without effort. Keep the software patched either way.",
        (asvs("13.4.6"), top10("A02")),
    ),
    Spec(
        "WG-POWERED-BY",
        "Response headers reveal the framework",
        Severity.LOW,
        "disclosure",
        "Remove X-Powered-By, X-AspNet-Version, X-AspNetMvc-Version and X-Generator "
        "(e.g. Express: app.disable('x-powered-by'); PHP: expose_php = Off; "
        "ASP.NET: enableVersionHeader=false).",
        (asvs("13.4.6"), top10("A02")),
    ),
    Spec(
        "WG-DIRECTORY-LISTING",
        "Directory listing is enabled",
        Severity.MEDIUM,
        "disclosure",
        "Turn off automatic directory indexes (nginx: autoindex off; Apache: "
        "Options -Indexes) so backups, uploads and source files cannot be browsed.",
        (asvs("13.4.3"), top10("A02")),
    ),
    Spec(
        "WG-VERBOSE-ERROR",
        "Error page shows a stack trace or debug output",
        Severity.MEDIUM,
        "disclosure",
        "Turn off debug mode in production and return a generic error page; log the "
        "details server-side instead.",
        (asvs("16.5.1"), asvs("13.4.2"), top10("A10")),
    ),
    # --- exposure --------------------------------------------------------------
    Spec(
        "WG-GIT-EXPOSED",
        "Git repository is downloadable (/.git/)",
        Severity.CRITICAL,
        "exposure",
        "Remove .git from the web root, or block it (nginx: location ~ /\\.git { deny all; }; "
        "Apache: RedirectMatch 404 /\\.git). Anyone can rebuild the source code, history and "
        "any committed secrets from it; rotate those secrets.",
        (asvs("13.4.1"), top10("A02")),
    ),
    Spec(
        "WG-ENV-EXPOSED",
        "Environment file is downloadable (/.env)",
        Severity.CRITICAL,
        "exposure",
        "Remove .env from the web root and block dotfiles at the web server. Treat every "
        "value in it as leaked: rotate passwords, API keys and signing keys now.",
        (asvs("13.4.7"), asvs("13.3.1"), top10("A02")),
    ),
)

_NOTES = {
    "WG-CSP-UNSAFE-INLINE": "ASVS 3.4.3 asks for nonces or hashes rather than naming "
    "'unsafe-inline' itself.",
    "WG-CSP-UNSAFE-EVAL": "ASVS 5.0 has no requirement naming 'unsafe-eval'; 3.4.3 is the "
    "closest (a CSP that limits script execution).",
    "WG-PERMISSIONS-POLICY": "No ASVS 5.0 requirement covers Permissions-Policy; reported "
    "as information only.",
    "WG-NO-HTTPS-REDIRECT": "ASVS 5.0 has no explicit redirect requirement; 12.2.1 requires "
    "TLS for all external HTTP traffic with no unencrypted fallback.",
    "WG-TLS-EXPIRED": "ASVS 5.0 does not name expiry; 12.2.2 requires publicly trusted "
    "certificates, which an expired one is not.",
    "WG-TLS-NOT-YET-VALID": "Covered by 12.2.2 (publicly trusted certificates).",
    "WG-TLS-EXPIRING-SOON": "Early warning for 12.2.2; not a failure yet.",
    "WG-TLS-HOSTNAME-MISMATCH": "ASVS 5.0 does not name hostname checks; 12.2.2 requires "
    "certificates browsers trust for this site.",
    "WG-SERVER-VERSION": "ASVS 13.4.6 speaks of backend component versions in general, not "
    "the Server header specifically.",
    "WG-POWERED-BY": "ASVS 13.4.6 speaks of backend component versions in general.",
    "WG-ENV-EXPOSED": "ASVS 5.0 does not name .env; 13.4.7 (serve only intended file "
    "types) and 13.3.1 (no secrets in deployed artifacts) are the closest.",
}

_SPECS = tuple(replace(s, note=_NOTES.get(s.id, "")) for s in _SPECS)

CATALOG: dict[str, Spec] = {s.id: s for s in _SPECS}


def spec(finding_id: str) -> Spec:
    return CATALOG[finding_id]
