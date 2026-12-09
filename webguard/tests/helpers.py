"""Builders for check tests."""

from webguard.models import Fetch, HTTPResponse, Observation


def response(
    headers: list[tuple[str, str]] | None = None,
    *,
    url: str = "https://site.test/",
    status: int = 200,
    body: bytes = b"",
) -> HTTPResponse:
    return HTTPResponse(
        url=url,
        status=status,
        http_version="HTTP/1.1",
        headers=headers or [],
        elapsed_ms=1,
        body_bytes=len(body),
        truncated=False,
        body_excerpt="",
        body=body,
    )


def observation(resp: HTTPResponse | None) -> Observation:
    page = Fetch(requested_url=resp.url if resp else "https://site.test/", response=resp)
    return Observation(target=page.requested_url, page=page, requests_made=1)
