"""A fixed, fully deterministic report used by the golden and HTML tests.

It is built by hand (no network, no random probe path, fixed clock) and
then run through the real checks and scoring, so it exercises most of the
schema: a redirect chain, Set-Cookie masking, an exposed .env, a TLS
probe with legacy protocols, fixes and references.
"""

from datetime import UTC, datetime

from tests.helpers import response
from webguard.checks import run_all
from webguard.models import (
    Fetch,
    Observation,
    RedirectHop,
    ScanReport,
    ScopeSummary,
    TLSInfo,
)
from webguard.scanner import _redact
from webguard.scoring import score

T0 = datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
T1 = datetime(2026, 1, 2, 3, 4, 9, tzinfo=UTC)
HOSTILE = "<script>alert(1)</script>"


def build() -> ScanReport:
    page_resp = response(
        [
            ("Server", "nginx/1.27.5"),
            ("Content-Type", "text/html"),
            ("Set-Cookie", "sessionid=s3cr3t-cookie-value; Path=/"),
            ("X-Hostile", HOSTILE),
        ],
        url="https://site.test/app/",
        body=b"<html><head><title>Index of /</title></head></html>",
    )
    page = Fetch(
        requested_url="https://site.test/",
        chain=[
            RedirectHop(
                url="https://site.test/",
                status=302,
                location="https://site.test/app/",
                followed=True,
            )
        ],
        response=page_resp,
    )
    twin = Fetch(
        requested_url="http://site.test/",
        response=response(url="http://site.test/", body=b"plain"),
    )
    missing = Fetch(
        requested_url="https://site.test/webguard-0123456789abcdef0123456789abcdef",
        response=response(
            url="https://site.test/webguard-0123456789abcdef0123456789abcdef",
            status=404,
            body=b"Not Found",
        ),
    )
    env_body = b"APP_KEY=env-secret-value\nDB_PASSWORD=hunter2\n"
    env_resp = response(
        [("Content-Type", "text/plain")], url="https://site.test/.env", body=env_body
    )
    env_resp.body_excerpt = env_body.decode()
    probes = {
        "/.git/HEAD": Fetch(
            requested_url="https://site.test/.git/HEAD",
            response=response(url="https://site.test/.git/HEAD", status=404),
        ),
        "/.env": _redact(Fetch(requested_url="https://site.test/.env", response=env_resp)),
    }
    tls = TLSInfo(
        host="site.test",
        port=443,
        version="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        subject="CN=site.test",
        issuer="CN=site.test",
        serial_number="01",
        sans=["site.test"],
        not_before=datetime(2025, 6, 1, tzinfo=UTC),
        not_after=datetime(2099, 1, 1, tzinfo=UTC),  # far away: expiry checks use the real clock
        key_type="RSA",
        key_bits=2048,
        signature_algorithm="sha256WithRSAEncryption",
        self_signed=True,
        verified=False,
        verify_error="self-signed certificate",
        hostname_match=True,
        legacy_protocols={"TLSv1": "accepted", "TLSv1.1": "refused"},
    )
    obs = Observation(
        target="https://site.test/",
        page=page,
        http_twin=twin,
        tls=tls,
        missing_page=missing,
        probes=probes,
        requests_made=5,
        tls_handshakes=4,
    )
    findings = run_all(obs)
    return ScanReport(
        version="1.0.0",
        started_at=T0,
        finished_at=T1,
        target="https://site.test/",
        scope=ScopeSummary(name="golden", allow=["site.test"]),
        observation=obs,
        findings=findings,
        score=score(findings),
    )
