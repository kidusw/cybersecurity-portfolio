"""The rules file: defaults, overrides, strict validation, round trip."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from packetscope.models import Severity
from packetscope.rules.config import ConfigError, RulesConfig, load, to_yaml


def write(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "rules.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_no_file_means_defaults() -> None:
    config = load(None)
    assert config == RulesConfig()
    assert config.port_scan.min_ports == 20
    assert config.cleartext_creds.severity is Severity.HIGH
    assert config.rare_tlds is None


def test_empty_file_means_defaults(tmp_path: Path) -> None:
    assert load(write(tmp_path, "")) == RulesConfig()


def test_file_overrides_only_what_it_names(tmp_path: Path) -> None:
    config = load(write(tmp_path, "port_scan:\n  min_ports: 50\n  severity: HIGH\n"))
    assert config.port_scan.min_ports == 50
    assert config.port_scan.severity is Severity.HIGH
    assert config.port_scan.min_hosts == 20
    assert config.beacon == RulesConfig().beacon


def test_values_are_normalized(tmp_path: Path) -> None:
    config = load(
        write(tmp_path, "rare_tlds: [.XYZ, top]\ndns_tunnel:\n  allow_domains: [Example.COM.]\n")
    )
    assert config.rare_tlds == ("xyz", "top")
    assert config.dns_tunnel.allow_domains == ("example.com",)


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("port_scan:\n  min_port: 5\n", "port_scan.min_port: Extra inputs are not permitted"),
        ("portscan:\n  min_ports: 5\n", "portscan: Extra inputs are not permitted"),
        ("port_scan:\n  min_ports: many\n", "port_scan.min_ports"),
        ("port_scan:\n  min_ports: 1\n", "greater than or equal to 2"),
        ("beacon:\n  severity: urgent\n", "beacon.severity"),
        ("dns_tunnel:\n  min_label_len: 64\n", "less than or equal to 63"),
        ("- a\n- b\n", "expected a mapping"),
        ("port_scan: [\n", "is not valid YAML"),
    ],
)
def test_invalid_files_are_rejected_with_the_reason(
    tmp_path: Path, text: str, message: str
) -> None:
    with pytest.raises(ConfigError, match=None) as caught:
        load(write(tmp_path, text))
    assert message in str(caught.value)
    assert "rules.yaml" in str(caught.value)


def test_unreadable_file(tmp_path: Path) -> None:
    with pytest.raises(ConfigError, match="cannot read"):
        load(tmp_path / "missing.yaml")


def test_yaml_round_trip(tmp_path: Path) -> None:
    text = to_yaml(RulesConfig())
    assert "port_scan:" in text
    assert "rare_tlds" not in text  # None means "the bundled list": left out
    assert load(write(tmp_path, text)) == RulesConfig()
    changed = load(write(tmp_path, "beacon:\n  max_jitter: 0.3\nrare_tlds: [zip]\n"))
    assert load(write(tmp_path, to_yaml(changed))) == changed


def test_yaml_is_safe_loaded(tmp_path: Path) -> None:
    path = write(tmp_path, "port_scan: !!python/object/apply:os.system ['echo hi']\n")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load(path)
    assert isinstance(yaml.safe_load("a: 1"), dict)
