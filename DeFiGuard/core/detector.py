from __future__ import annotations

from core.analyzer import AnalysisResult
from core.rules import BaseRule, RiskFinding, get_all_rules


class Detector:
    """Load rules, run detection, collect findings."""

    def __init__(self, rules: list[BaseRule] | None = None):
        self.rules = rules or get_all_rules()

    def run(self, analysis: AnalysisResult) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for rule in self.rules:
            findings.extend(rule.detect(analysis))
        return findings

    def run_by_rule(self, analysis: AnalysisResult) -> dict[str, list[RiskFinding]]:
        return {rule.id: rule.detect(analysis) for rule in self.rules}

    @property
    def rule_count(self) -> int:
        return len(self.rules)
