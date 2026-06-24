from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from config import REPORTS_FOLDER, RISK_LEVELS, RISK_WEIGHTS
from core.analyzer import AnalysisResult
from core.graph import CallGraph
from core.rules import RiskFinding


class RiskEngine:
    """Compute risk score from findings."""

    def __init__(self, weights: dict | None = None):
        self.weights = weights or RISK_WEIGHTS

    def score(self, findings: list[RiskFinding]) -> int:
        total_deduction = 0
        counted_rules: set[str] = set()
        for f in findings:
            if f.rule_id == "RULE006":
                continue
            w = self.weights.get(f.rule_id, f.weight)
            key = (f.rule_id, f.function, f.line, f.message)
            if key in counted_rules:
                continue
            counted_rules.add(key)
            total_deduction += w
        return max(0, min(100, 100 - total_deduction))

    def level(self, score: int) -> str:
        for threshold, name in RISK_LEVELS:
            if score >= threshold:
                return name
        return "Critical"


class ReportGenerator:
    """Generate JSON and structured analysis reports."""

    def __init__(self, risk_engine: RiskEngine | None = None):
        self.risk_engine = risk_engine or RiskEngine()

    def build(
        self,
        analysis: AnalysisResult,
        findings: list[RiskFinding],
        filename: str = "",
    ) -> dict:
        score = self.risk_engine.score(findings)
        risk = self.risk_engine.level(score)
        security_findings = [f for f in findings if f.rule_id != "RULE006"]
        asset_findings = [f for f in findings if f.rule_id == "RULE006"]

        rule_hits: dict[str, int] = {}
        severity_dist: dict[str, int] = {}
        for f in security_findings:
            rule_hits[f.rule_id] = rule_hits.get(f.rule_id, 0) + 1
            severity_dist[f.severity] = severity_dist.get(f.severity, 0) + 1

        call_graph = CallGraph(analysis).to_echarts_data()

        return {
            "filename": filename,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "score": score,
            "risk": risk,
            "finding_count": len(security_findings),
            "asset_function_count": len(asset_findings),
            "findings": [f.to_dict() for f in security_findings],
            "asset_functions": [f.to_dict() for f in asset_findings],
            "summary": {
                "contracts": len(analysis.contracts),
                "functions": len(analysis.functions),
                "state_variables": len(analysis.state_variables),
                "calls": len(analysis.calls),
            },
            "charts": {
                "risk_level": risk,
                "score": score,
                "severity_distribution": severity_dist,
                "rule_hits": rule_hits,
                "asset_function_count": len(asset_findings),
                "call_graph": call_graph,
            },
            "analysis": analysis.to_dict(),
        }

    def save_json(self, report: dict, output_path: str | Path) -> Path:
        path = Path(output_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)
        return path

    def save_to_reports_dir(self, report: dict, base_name: str) -> Path:
        safe = Path(base_name).stem
        out = Path(REPORTS_FOLDER) / f"{safe}_report.json"
        return self.save_json(report, out)
