import pytest

from tests.helpers import response
from webguard.checks import disclosure
from webguard.models import Fetch, Observation, Severity


def obs(
    page_headers: list[tuple[str, str]] | None = None,
    *,
    page_body: bytes = b"",
    missing_status: int = 404,
    missing_body: bytes = b"Not Found",
    missing_headers: list[tuple[str, str]] | None = None,
) -> Observation:
    page = Fetch(
        requested_url="https://site.test/",
        response=response(page_headers or [], body=page_body),
    )
    missing = Fetch(
        requested_url="https://site.test/webguard-x",
        response=response(
            missing_headers or [],
            url="https://site.test/webguard-x",
            status=missing_status,
            body=missing_body,
        ),
    )
    return Observation(
        target="https://site.test/", page=page, missing_page=missing, requests_made=2
    )


def by_id(o: Observation) -> dict[str, tuple[Severity, str]]:
    return {f.id: (f.severity, f.evidence) for f in disclosure.check(o)}


@pytest.mark.parametrize(
    ("server", "severity"),
    [
        ("nginx/1.27.5", Severity.LOW),
        ("Apache/2.4.62 (Debian)", Severity.LOW),
        ("Microsoft-IIS/10.0", Severity.LOW),
        ("nginx", Severity.INFO),
        ("cloudflare", Severity.INFO),
    ],
)
def test_server_header(server: str, severity: Severity) -> None:
    assert by_id(obs([("Server", server)]))["WG-SERVER-VERSION"] == (severity, f"Server: {server}")


def test_server_version_found_on_error_page_only() -> None:
    found = by_id(obs([("Server", "Apache")], missing_headers=[("Server", "Apache/2.4.62")]))
    assert found["WG-SERVER-VERSION"] == (Severity.LOW, "Server: Apache/2.4.62")


def test_no_server_header() -> None:
    assert "WG-SERVER-VERSION" not in by_id(obs([]))


def test_powered_by() -> None:
    found = by_id(obs([("X-Powered-By", "Express"), ("X-AspNet-Version", "4.0.30319")]))
    assert found["WG-POWERED-BY"] == (
        Severity.LOW,
        "x-powered-by: Express; x-aspnet-version: 4.0.30319",
    )


@pytest.mark.parametrize(
    "body",
    [
        b"<html><head><title>Index of /</title></head><body><h1>Index of /</h1>",
        b"<html><head><title>Index of /uploads</title>",
        b"<html><title>Directory listing for /</title><body><ul><li>",  # python http.server
        b'<pre><A HREF="/">[To Parent Directory]</A>',  # IIS
    ],
)
def test_directory_listing(body: bytes) -> None:
    assert "WG-DIRECTORY-LISTING" in by_id(obs(page_body=body))


def test_page_merely_mentioning_index_is_fine() -> None:
    assert "WG-DIRECTORY-LISTING" not in by_id(obs(page_body=b"<p>See the Index of terms.</p>"))


@pytest.mark.parametrize(
    ("body", "framework"),
    [
        (b'Traceback (most recent call last):\n  File "app.py", line 3', "Python traceback"),
        (
            b"You're seeing this error because you have <code>DEBUG = True</code>",
            "Django debug page",
        ),
        (b"<title>Werkzeug Debugger</title>", "Werkzeug debugger"),
        (b"at com.acme.web.Ctrl.handle(Ctrl.java:42)", "Java stack trace"),
        (b"java.lang.NullPointerException", "Java exception"),
        (b"<h1>Server Error in '/' Application.</h1>", "ASP.NET error page"),
        (b"<b>Fatal error</b>:  Uncaught Error in /var/www/x.php on line <b>12</b>", "PHP error"),
        (b"Whoops, looks like something went wrong.", "Laravel / Whoops"),
        (
            b"Error: boom\n    at Layer.handle "
            b"(/app/node_modules/express/lib/router/layer.js:95:5)",
            "Node.js stack trace",
        ),
        (b"You have an error in your SQL syntax; check the manual", "SQL error"),
    ],
)
def test_verbose_errors(body: bytes, framework: str) -> None:
    severity, evidence = by_id(obs(missing_status=500, missing_body=body))["WG-VERBOSE-ERROR"]
    assert severity == Severity.MEDIUM
    assert evidence.startswith(f"{framework} in a 500 response: ")


@pytest.mark.parametrize(
    "body",
    [
        b"<h1>404 Not Found</h1><hr><center>nginx</center>",
        b"<title>Whitelabel Error Page</title> There was an unexpected error (type=Not Found)",
        b"Something went wrong. Please try again later.",
    ],
)
def test_generic_error_pages_are_fine(body: bytes) -> None:
    assert "WG-VERBOSE-ERROR" not in by_id(obs(missing_body=body))
