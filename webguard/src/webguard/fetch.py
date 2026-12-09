"""The only module that sends HTTP requests.

Every request goes through `Fetcher._send`, which enforces the request
budget, paces requests by `Config.delay`, caps the body size and records the
response. Redirects are followed by hand so each hop can be scope-checked
*before* it is requested; see docs/design.md, "Redirects are followed by hand".

Certificates are not verified here (``verify=False``): WebGuard must still be
able to read the headers of a site with a broken certificate, and TLS is
judged separately by the TLS probe. Nothing secret is ever sent, and
``trust_env=False`` keeps ``.netrc`` credentials and proxy settings from the
environment out of the requests.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from types import TracebackType

import httpx

from webguard.config import Config
from webguard.models import Fetch, HTTPResponse, RedirectHop
from webguard.scope import OutOfScopeError, Resolver, Scope, system_resolve

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
EXCERPT_CHARS = 256
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_WHITESPACE = re.compile(r"\s+")


# httpx prepares a redirect request for every 3xx with a Location header, even
# with follow_redirects=False, and raises InvalidURL on odd values such as
# "javascript:alert(1)" before WebGuard can read the response. The transport
# wrapper renames the header so httpx leaves it alone; `_send` restores it.
_HIDDEN_LOCATION = "x-webguard-location"


class _HideLocation(httpx.BaseTransport):
    def __init__(self, inner: httpx.BaseTransport) -> None:
        self._inner = inner

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        response = self._inner.handle_request(request)
        raw = response.headers.raw
        if any(key.lower() == b"location" for key, _ in raw):
            response.headers = httpx.Headers(
                [
                    (_HIDDEN_LOCATION.encode() if key.lower() == b"location" else key, value)
                    for key, value in raw
                ]
            )
        return response

    def close(self) -> None:
        self._inner.close()


class BudgetExceededError(Exception):
    """The run already sent `Config.max_requests` requests."""


def excerpt(body: bytes, limit: int = EXCERPT_CHARS) -> str:
    """A short, single-line, printable preview of a body for evidence."""
    text = body[: limit * 4].decode("utf-8", errors="replace")
    text = _WHITESPACE.sub(" ", _CONTROL.sub(" ", text)).strip()
    return text[:limit]


def _describe_error(err: Exception) -> str:
    message = str(err) or err.__class__.__name__
    return f"{err.__class__.__name__}: {message}"


class Fetcher:
    """Sends GET requests for one scan, within scope, budget and pacing."""

    def __init__(
        self,
        scope: Scope,
        config: Config,
        *,
        resolve: Resolver = system_resolve,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._scope = scope
        self._config = config
        self._resolve = resolve
        self._sleep = sleep
        self._clock = clock
        self._last_start: float | None = None
        self.requests_made = 0
        inner = transport or httpx.HTTPTransport(
            verify=False,  # TLS is assessed separately, see module docstring
            trust_env=False,
        )
        self._client = httpx.Client(
            follow_redirects=False,
            trust_env=False,
            timeout=httpx.Timeout(config.timeout),
            headers={"User-Agent": config.user_agent, "Accept": "*/*"},
            transport=_HideLocation(inner),
        )

    def __enter__(self) -> Fetcher:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def close(self) -> None:
        self._client.close()

    def get(self, url: str | httpx.URL) -> Fetch:
        """GET url and follow redirects that stay in scope.

        Raises OutOfScopeError if url itself is out of scope (nothing is
        sent). Network errors are recorded on the returned Fetch, not raised.
        """
        current = httpx.URL(str(url))
        self._scope.check(current.host, self._resolve)

        fetch = Fetch(requested_url=str(current))
        visited: set[str] = set()
        while True:
            visited.add(str(current))
            try:
                response = self._send(current)
            except BudgetExceededError:
                fetch.error = "request budget exhausted"
                return fetch
            except httpx.HTTPError as err:
                fetch.error = _describe_error(err)
                return fetch

            fetch.response = response
            location = response.header("location")
            if response.status not in REDIRECT_STATUSES or not location:
                return fetch

            hop = RedirectHop(
                url=response.url,
                status=response.status,
                location=None,
                followed=False,
                set_cookies=response.set_cookies,
            )
            fetch.chain.append(hop)
            try:
                target = current.join(location.strip())
                if target.fragment:  # never sent to the server; keep URLs comparable
                    target = httpx.URL(str(target).split("#", 1)[0])
            except (httpx.InvalidURL, ValueError):
                hop.location = location
                hop.blocked_reason = "Location is not a valid URL"
                return fetch
            hop.location = str(target)

            reason = self._refusal(target, visited, len(fetch.chain))
            if reason:
                hop.blocked_reason = reason
                return fetch
            hop.followed = True
            current = target

    def _refusal(self, target: httpx.URL, visited: set[str], hops: int) -> str | None:
        """Why the next hop must not be requested, or None if it may."""
        if target.scheme not in ("http", "https"):
            return f"not an http(s) URL ({target.scheme})"
        if str(target) in visited:
            return "redirect loop"
        if hops > self._config.max_redirects:
            return f"more than {self._config.max_redirects} redirects"
        try:
            self._scope.check(target.host, self._resolve)
        except OutOfScopeError as err:
            return f"out of scope: {err.reason}"
        if self.requests_made >= self._config.max_requests:
            return "request budget exhausted"
        return None

    def _send(self, url: httpx.URL) -> HTTPResponse:
        if self.requests_made >= self._config.max_requests:
            raise BudgetExceededError
        self.pace()
        self.requests_made += 1
        started = self._clock()
        cap = self._config.max_body_bytes
        with self._client.stream("GET", url) as resp:
            body = bytearray()
            truncated = False
            for chunk in resp.iter_bytes():
                room = cap - len(body)
                if len(chunk) > room:
                    body += chunk[:room]
                    truncated = True
                    break
                body += chunk
            encoding = resp.headers.encoding
            headers = []
            for raw_key, raw_value in resp.headers.raw:
                key = raw_key.decode(encoding, "replace")
                if key == _HIDDEN_LOCATION:
                    key = "Location"
                headers.append((key, raw_value.decode(encoding, "replace")))
            return HTTPResponse(
                url=str(url),
                status=resp.status_code,
                http_version=resp.http_version,
                headers=headers,
                elapsed_ms=round((self._clock() - started) * 1000),
                body_bytes=len(body),
                truncated=truncated,
                body_excerpt=excerpt(bytes(body)),
                body=bytes(body),
            )

    def pace(self) -> None:
        """Wait until Config.delay has passed since the previous request or handshake."""
        now = self._clock()
        if self._last_start is not None:
            wait = self._last_start + self._config.delay - now
            if wait > 0:
                self._sleep(wait)
                now = self._clock()
        self._last_start = now
