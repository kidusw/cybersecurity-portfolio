import pytest
from pydantic import ValidationError

from webguard.config import Config, TargetError, normalize_target


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("https://example.test/", "https://example.test/"),
        ("http://example.test", "http://example.test/"),
        ("example.test", "https://example.test/"),
        ("example.test:8443/app?x=1", "https://example.test:8443/app?x=1"),
        ("  https://example.test/#frag ", "https://example.test/"),
        ("http://[::1]:8080/", "http://[::1]:8080/"),
    ],
)
def test_normalize_target(raw: str, expected: str) -> None:
    assert str(normalize_target(raw)) == expected


@pytest.mark.parametrize(
    ("raw", "message"),
    [
        ("", "empty"),
        ("ftp://example.test/", "only http and https"),
        ("file:///etc/passwd", "only http and https"),
        ("https://user:pw@example.test/", "user name and password"),
        ("https:///path", "no host|not a valid URL"),
    ],
)
def test_normalize_target_rejects(raw: str, message: str) -> None:
    with pytest.raises(TargetError, match=message):
        normalize_target(raw)


def test_config_defaults_are_gentle() -> None:
    config = Config()
    assert config.timeout == 10.0
    assert config.delay == 0.5
    assert config.max_redirects == 10
    assert config.max_body_bytes == 1024 * 1024
    assert config.user_agent.startswith("WebGuard/")


@pytest.mark.parametrize(
    "overrides",
    [
        {"timeout": 0},
        {"timeout": 500},
        {"delay": -1},
        {"user_agent": ""},
        {"user_agent": "x\r\nX-Injected: 1"},
        {"max_redirects": 11},
        {"max_requests": 0},
    ],
)
def test_config_rejects(overrides: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        Config.model_validate(overrides)
