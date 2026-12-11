"""docs/detections.md is generated from the rules and must be current."""

from __future__ import annotations

from pathlib import Path

from typer.testing import CliRunner

from packetscope.cli import app
from packetscope.rules import docs, engine
from packetscope.rules.config import RulesConfig

DOC = Path(__file__).resolve().parent.parent / "docs" / "detections.md"


def test_committed_doc_is_current() -> None:
    expected = docs.render()
    actual = DOC.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert actual == expected, (
        "docs/detections.md is stale: run "
        "`uv run packetscope rules --markdown > docs/detections.md`"
    )


def test_every_rule_and_setting_is_documented() -> None:
    text = docs.render()
    for rule in engine.RULES:
        assert f"## {rule.id}" in text
        assert rule.evidence, rule.id
        for name in type(engine.settings(RulesConfig(), rule)).model_fields:
            assert f"| `{name}` |" in text, (rule.id, name)
    assert "| `rare_tlds` |" in text


def test_every_setting_has_a_description() -> None:
    for rule in engine.RULES:
        fields = type(engine.settings(RulesConfig(), rule)).model_fields
        for name, info in fields.items():
            if name not in ("enabled", "severity"):
                assert info.description, (rule.id, name)


def test_doc_reflects_the_given_settings() -> None:
    config = RulesConfig.model_validate({"port_scan": {"min_ports": 50, "enabled": False}})
    text = docs.render(config)
    assert "| `min_ports` | 50 |" in text
    assert "| `enabled` | false |" in text


def test_dns_rules_get_only_their_own_text() -> None:
    text = docs.render()
    burst = text[text.index("## PS-DNS-BURST") : text.index("## PS-DNS-TUNNEL")]
    assert "iodine" not in burst
    tunnel = text[text.index("## PS-DNS-TUNNEL") : text.index("## PS-DNS-NXDOMAIN")]
    assert "iodine" in tunnel


def test_cli_markdown() -> None:
    result = CliRunner().invoke(app, ["rules", "--markdown"])
    assert result.exit_code == 0
    assert result.stdout == docs.render()
