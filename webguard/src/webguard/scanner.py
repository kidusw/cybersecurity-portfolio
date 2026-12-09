"""Collects the Observation for one target: the only place that decides what to request.

The request list is fixed here, not driven by response content (apart from
scope-checked redirects), so WebGuard cannot be steered into crawling:

1. GET the target URL, following in-scope redirects.
2. For an https:// target on the default port, GET the http:// twin to see
   whether plain HTTP redirects to HTTPS.
3. TLS probe of the HTTPS endpoint: where the page ended up, or the target,
   or, for a plain-HTTP site, port 443 of the same host.
"""

from __future__ import annotations

import httpx

from webguard.fetch import Fetcher
from webguard.models import Observation, TLSInfo
from webguard.scope import OutOfScopeError, Resolver, Scope
from webguard.tlsprobe import TLSProbe


def https_endpoint(target: httpx.URL, final_url: str | None) -> tuple[str, int]:
    """Where to inspect TLS: the final HTTPS page, else the HTTPS target, else host:443."""
    if final_url and final_url.startswith("https://"):
        url = httpx.URL(final_url)
        return url.host, url.port or 443
    if target.scheme == "https":
        return target.host, target.port or 443
    return target.host, 443


def collect(
    target: httpx.URL,
    fetcher: Fetcher,
    scope: Scope,
    resolve: Resolver,
    probe: TLSProbe,
) -> Observation:
    page = fetcher.get(target)
    obs = Observation(target=str(target), page=page, requests_made=0)
    if page.response is None:
        obs.requests_made = fetcher.requests_made
        return obs  # unreachable: nothing else is worth sending

    if target.scheme == "https":
        if target.port in (None, 443):
            obs.http_twin = fetcher.get(target.copy_with(scheme="http", port=None))
        else:
            obs.http_twin_note = (
                f"not tested: the target uses port {target.port}, so the matching "
                "plain-HTTP port is unknown"
            )

    host, port = https_endpoint(target, page.final_url)
    try:
        scope.check(host, resolve)
    except OutOfScopeError as err:  # pragma: no cover - final URLs are scope-checked already
        obs.tls = TLSInfo(host=host, port=port, error=f"not probed: {err}")
    else:
        obs.tls = probe.inspect(host, port)

    obs.requests_made = fetcher.requests_made
    obs.tls_handshakes = probe.handshakes
    return obs
