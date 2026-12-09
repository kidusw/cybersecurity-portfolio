"""Integration tests against the Docker lab (lab/docker-compose.yml).

Opt-in: `just lab-up`, then `just test-lab` (pytest -m lab). Each scan runs
in the WebGuard container on the lab's internal network, so nothing here
opens a socket from the test process itself.
"""

import json
import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

import pytest

pytestmark = pytest.mark.lab

ROOT = Path(__file__).resolve().parents[1]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "lab" / "docker-compose.yml")]
REPORTS = ROOT / "reports"


def scan(url: str, *extra: str) -> tuple[int, dict[str, Any]]:
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    REPORTS.mkdir(exist_ok=True)
    name = f"lab-test-{uuid.uuid4().hex[:8]}.json"
    cmd = [
        *COMPOSE, "run", "--rm", "scanner", "scan", url,
        "--scope-file", "/lab/scope.yaml", "--ca-file", "/lab/certs/ca.crt",
        "--delay", "0.1", "-o", f"/reports/{name}", *extra,
    ]  # fmt: skip
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)  # noqa: S603
    out = REPORTS / name
    if not out.exists():
        pytest.fail(f"no report (exit {done.returncode}); is the lab up?\n{done.stderr[-2000:]}")
    try:
        return done.returncode, json.loads(out.read_text(encoding="utf-8"))
    finally:
        out.unlink()


def ids(report: dict[str, Any]) -> set[str]:
    return {f["id"] for f in report["findings"]}


def test_hardened_nginx_gets_an_a() -> None:
    code, report = scan("https://172.29.0.30/", "--fail-on", "low")
    assert code == 0
    assert report["score"]["score"] == 100
    assert report["score"]["grade"] == "A"
    assert ids(report) == {"WG-SERVER-VERSION"}  # info only: "Server: nginx", no version
    tls = report["observation"]["tls"]
    assert tls["verified"] is True
    assert tls["hostname_match"] is True
    assert tls["legacy_protocols"] == {"TLSv1": "refused", "TLSv1.1": "refused"}


def test_weak_nginx_triggers_every_misconfiguration() -> None:
    code, report = scan("http://172.29.0.20/", "--fail-on", "critical")
    assert code == 1
    assert report["score"]["grade"] == "F"
    assert ids(report) >= {
        "WG-GIT-EXPOSED", "WG-ENV-EXPOSED", "WG-DIRECTORY-LISTING", "WG-VERBOSE-ERROR",
        "WG-SERVER-VERSION", "WG-POWERED-BY", "WG-NO-HTTPS-REDIRECT", "WG-CSP-MISSING",
        "WG-XCTO-MISSING", "WG-FRAMING", "WG-REFERRER-POLICY", "WG-COOKIE-NO-HTTPONLY",
        "WG-COOKIE-NO-SAMESITE", "WG-TLS-SELF-SIGNED", "WG-TLS-HOSTNAME-MISMATCH",
        "WG-TLS-LEGACY-PROTOCOL", "WG-TLS-WEAK-KEY",
    }  # fmt: skip
    text = json.dumps(report)
    for secret in ("lab-fake-app-key-0000", "lab-fake-password", "lab-not-a-secret"):
        assert secret not in text


def test_juice_shop_soft_404s_are_not_exposures() -> None:
    _, report = scan("http://172.29.0.10:3000/")
    # Juice Shop answers /.git/HEAD, /.env and random paths with its app page.
    probes = report["observation"]["probes"]
    assert all(p["response"]["status"] == 200 for p in probes.values())
    assert not ids(report) & {"WG-GIT-EXPOSED", "WG-ENV-EXPOSED", "WG-DIRECTORY-LISTING"}
    assert {"WG-NO-HTTPS", "WG-CSP-MISSING"} <= ids(report)


def test_out_of_scope_target_sends_nothing() -> None:
    if shutil.which("docker") is None:
        pytest.skip("docker is not installed")
    cmd = [*COMPOSE, "run", "--rm", "scanner", "scan", "http://192.0.2.1/",
           "--scope-file", "/lab/scope.yaml"]  # fmt: skip
    done = subprocess.run(cmd, capture_output=True, text=True, timeout=300, check=False)  # noqa: S603
    assert done.returncode == 2
    assert "nothing was sent" in done.stderr
