"""Is the site served over HTTPS, and does plain HTTP redirect to it?"""

from __future__ import annotations

from webguard.checks.catalog import spec
from webguard.models import Fetch, Finding, Observation


def reaches_https(fetch: Fetch) -> bool:
    """True if the fetch ended on HTTPS or was sent there by a redirect (even an unfollowed one)."""
    if fetch.response is not None and fetch.response.url.startswith("https://"):
        return True
    return bool(fetch.chain) and (fetch.chain[-1].location or "").startswith("https://")


def _served_plain(fetch: Fetch) -> str:
    resp = fetch.response
    assert resp is not None  # noqa: S101 - callers check
    return (
        f"{fetch.requested_url} answered {resp.status} over plain HTTP without redirecting to HTTPS"
    )


def check(obs: Observation) -> list[Finding]:
    page = obs.page
    if page.response is None:
        return []

    if obs.target.startswith("https://"):
        twin = obs.http_twin
        if twin is None or twin.response is None or reaches_https(twin):
            return []  # HTTP not served at all, or it redirects: both fine
        return [spec("WG-NO-HTTPS-REDIRECT").finding(twin.requested_url, _served_plain(twin))]

    # http:// target
    if reaches_https(page):
        return []
    tls = obs.tls
    if tls is None or tls.error is not None:
        reason = tls.error if tls else "not tested"
        where = f"https://{tls.host}:{tls.port}" if tls else "HTTPS"
        return [
            spec("WG-NO-HTTPS").finding(
                page.requested_url,
                f"{_served_plain(page)}; {where} did not complete a TLS handshake ({reason})",
            )
        ]
    return [spec("WG-NO-HTTPS-REDIRECT").finding(page.requested_url, _served_plain(page))]
