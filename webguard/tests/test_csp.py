import pytest

from webguard.checks import csp


def test_parse_policy_lowercases_keywords_but_not_nonces() -> None:
    policy = csp.parse_policy(
        "Script-Src 'SELF' 'nonce-AbC123' HTTPS://CDN.test; OBJECT-SRC 'none'"
    )
    assert policy.get("script-src") == ("'self'", "'nonce-AbC123'", "https://cdn.test")
    assert policy.get("object-src") == ("'none'",)


def test_first_directive_wins() -> None:
    policy = csp.parse_policy("script-src 'self'; script-src *")
    assert policy.get("script-src") == ("'self'",)


def test_meta_policies_ignore_header_only_directives() -> None:
    policy = csp.parse_policy("frame-ancestors 'none'; script-src 'self'", from_meta=True)
    assert policy.get("frame-ancestors") is None
    assert policy.get("script-src") == ("'self'",)


def test_parse_header_splits_comma_separated_policies() -> None:
    policies = csp.parse_header("default-src 'self', script-src 'none'")
    assert [p.text for p in policies] == ["default-src 'self'", "script-src 'none'"]


@pytest.mark.parametrize(
    ("policy", "inline", "eval_", "broad"),
    [
        ("default-src 'self'", False, False, []),
        ("script-src 'self' 'unsafe-inline'", True, False, []),
        ("script-src 'unsafe-inline' 'nonce-r4nd0m'", False, False, []),  # nonce wins
        ("script-src 'unsafe-inline' 'sha256-abc='", False, False, []),
        ("script-src 'self' 'unsafe-eval'", False, True, []),
        ("script-src 'self' 'wasm-unsafe-eval'", False, False, []),
        ("script-src * 'self'", False, False, ["*"]),
        ("script-src https: data:", False, False, ["https:", "data:"]),
        ("script-src 'nonce-x' 'strict-dynamic' https:", False, False, []),
        ("default-src *; script-src 'self'", False, False, []),  # script-src overrides
        ("img-src 'self'", True, True, ["(no script-src or default-src)"]),
    ],
)
def test_script_rules(policy: str, inline: bool, eval_: bool, broad: list[str]) -> None:
    parsed = csp.parse_policy(policy)
    assert csp.allows_inline_script(parsed) is inline
    assert csp.allows_eval(parsed) is eval_
    assert csp.broad_script_sources(parsed) == broad


@pytest.mark.parametrize(
    ("policy", "blocked"),
    [
        ("object-src 'none'", True),
        ("default-src 'none'", True),
        ("default-src 'none'; object-src 'self'", False),
        ("default-src 'self'", False),
        ("script-src 'self'", False),
    ],
)
def test_blocks_objects(policy: str, blocked: bool) -> None:
    assert csp.blocks_objects(csp.parse_policy(policy)) is blocked


@pytest.mark.parametrize(
    ("policy", "restricted"),
    [
        ("base-uri 'none'", True),
        ("base-uri 'self'", True),
        ("base-uri *", False),
        ("default-src 'none'", False),  # base-uri does not fall back to default-src
    ],
)
def test_restricts_base(policy: str, restricted: bool) -> None:
    assert csp.restricts_base(csp.parse_policy(policy)) is restricted
