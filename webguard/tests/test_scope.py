from pathlib import Path

import pytest

from webguard.scope import OutOfScopeError, Resolver, Scope, ScopeError

LAB = Scope.parse(
    {
        "name": "lab",
        "allow": [
            "localhost",
            "juice-shop",
            "*.lab.test",
            "127.0.0.1",
            "::1",
            "172.29.0.0/24",
        ],
    }
)


def fake_dns(table: dict[str, list[str]]) -> Resolver:
    def resolve(host: str) -> list[str]:
        return table.get(host, [])

    return resolve


NO_DNS = fake_dns({})


@pytest.mark.parametrize(
    "host",
    [
        "localhost",
        "LOCALHOST",
        "localhost.",
        "juice-shop",
        "a.lab.test",
        "a.b.lab.test",
        "127.0.0.1",
        "::1",
        "[::1]",
        "172.29.0.10",
        "::ffff:172.29.0.10",  # IPv4-mapped IPv6 counts as the IPv4 address
    ],
)
def test_allowed_without_dns(host: str) -> None:
    LAB.check(host, NO_DNS)


@pytest.mark.parametrize(
    ("host", "reason"),
    [
        ("lab.test", "does not resolve"),  # wildcard does not cover the bare domain
        ("evil-lab.test", "does not resolve"),  # suffix match is on a dot boundary
        ("example.com", "does not resolve"),
        ("127.0.0.2", "not in any allowed"),
        ("172.29.1.1", "not in any allowed"),
        ("::2", "not in any allowed"),
        ("", "empty host"),
    ],
)
def test_refused(host: str, reason: str) -> None:
    with pytest.raises(OutOfScopeError, match=reason):
        LAB.check(host, NO_DNS)


def test_unlisted_name_allowed_when_every_address_is_in_scope() -> None:
    dns = fake_dns({"web.internal": ["172.29.0.10", "172.29.0.11"]})
    LAB.check("web.internal", dns)


def test_unlisted_name_refused_when_any_address_is_outside() -> None:
    dns = fake_dns({"web.internal": ["172.29.0.10", "203.0.113.5"]})
    with pytest.raises(OutOfScopeError, match=r"203\.0\.113\.5"):
        LAB.check("web.internal", dns)


def test_listed_name_is_not_resolved() -> None:
    def explode(host: str) -> list[str]:
        raise AssertionError(f"resolved {host}")

    LAB.check("juice-shop", explode)


@pytest.mark.parametrize(
    ("data", "message"),
    [
        (None, "expected a mapping"),
        ({"allow": []}, "non-empty list"),
        ({"allow": "localhost"}, "non-empty list"),
        ({"allow": [True]}, "must be a string"),
        ({"allow": [""]}, "empty entry"),
        ({"allow": ["0.0.0.0/0"]}, "too broad"),
        ({"allow": ["10.0.0.0/7"]}, "too broad"),
        ({"allow": ["2001:db8::/16"]}, "too broad"),
        ({"allow": ["300.1.1.1/24"]}, "not a valid IP or CIDR"),
        ({"allow": ["*.com"]}, "wildcard"),
        ({"allow": ["*.*.lab.test"]}, "wildcard"),
        ({"allow": ["exa mple.test"]}, "not a hostname"),
        ({"allow": ["http://example.test"]}, "not a valid IP or CIDR"),
    ],
)
def test_invalid_scope(data: object, message: str) -> None:
    with pytest.raises(ScopeError, match=message):
        Scope.parse(data)


def test_load_missing_file_explains_what_to_do(tmp_path: Path) -> None:
    with pytest.raises(ScopeError, match=r"scope\.example\.yaml"):
        Scope.load(tmp_path / "scope.yaml")


def test_load_example_file() -> None:
    example = Path(__file__).parents[1] / "configs" / "scope.example.yaml"
    scope = Scope.load(example)
    assert scope.name == "local docker lab"
    scope.check("172.29.0.5", NO_DNS)


def test_load_rejects_bad_yaml(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text("allow: [unclosed", encoding="utf-8")
    with pytest.raises(ScopeError, match="not valid YAML"):
        Scope.load(path)
