"""Run every enabled rule over an analysis and order the findings."""

from __future__ import annotations

from packetscope.analysis import Analysis
from packetscope.models import Finding, Severity
from packetscope.rules import beaconing, cleartext_creds, dns_rules, port_scan, unusual_port
from packetscope.rules.common import Rule
from packetscope.rules.config import RuleConfig, RulesConfig

RULES: tuple[Rule, ...] = (
    port_scan.RULE,
    dns_rules.BURST,
    dns_rules.TUNNEL,
    dns_rules.NXDOMAIN,
    beaconing.RULE,
    unusual_port.RULE,
    cleartext_creds.RULE,
)


def settings(config: RulesConfig, rule: Rule) -> RuleConfig:
    value = getattr(config, rule.key)
    assert isinstance(value, RuleConfig)  # noqa: S101 - RULES and RulesConfig are kept in step by tests
    return value


def run(analysis: Analysis, config: RulesConfig) -> list[Finding]:
    """All findings, most severe first, then by rule and explanation for a stable order."""
    findings: list[Finding] = []
    for rule in RULES:
        rule_config = settings(config, rule)
        if rule_config.enabled:
            findings.extend(rule.check(analysis, rule_config))
    return sorted(findings, key=lambda f: (f.severity.rank, f.rule_id, f.explanation))


def at_or_above(findings: list[Finding], threshold: Severity) -> list[Finding]:
    return [f for f in findings if f.severity.rank <= threshold.rank]
