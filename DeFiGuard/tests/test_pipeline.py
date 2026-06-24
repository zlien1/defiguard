from pathlib import Path

import pytest

from core.analyzer import Analyzer
from core.detector import Detector
from core.parser import Parser
from core.report import ReportGenerator, RiskEngine

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_parse_vulnerable_bank():
    ast = Parser().parse(SAMPLES / "VulnerableBank.sol")
    assert ast["type"] == "SourceUnit"


def test_analyzer_extracts_functions():
    ast = Parser().parse(SAMPLES / "VulnerableBank.sol")
    result = Analyzer().analyze(ast)
    names = [f.name for f in result.functions]
    assert "withdraw" in names
    assert "deposit" in names


def test_detector_finds_issues():
    ast = Parser().parse(SAMPLES / "VulnerableBank.sol")
    analysis = Analyzer().analyze(ast)
    findings = Detector().run(analysis)
    rule_ids = {f.rule_id for f in findings}
    assert "RULE001" in rule_ids
    assert "RULE004" in rule_ids
    assert "RULE005" in rule_ids


def test_risk_engine_score():
    ast = Parser().parse(SAMPLES / "VulnerableBank.sol")
    analysis = Analyzer().analyze(ast)
    findings = Detector().run(analysis)
    report = ReportGenerator().build(analysis, findings, "VulnerableBank.sol")
    assert report["score"] < 100
    assert report["risk"] in {"Safe", "Low", "Medium", "High", "Critical"}


def test_safe_vault_fewer_critical():
    ast = Parser().parse(SAMPLES / "SafeVault.sol")
    analysis = Analyzer().analyze(ast)
    findings = Detector().run(analysis)
    report = ReportGenerator().build(analysis, findings, "SafeVault.sol")
    vuln = Parser().parse(SAMPLES / "VulnerableBank.sol")
    vuln_analysis = Analyzer().analyze(vuln)
    vuln_report = ReportGenerator().build(vuln_analysis, Detector().run(vuln_analysis), "VulnerableBank.sol")
    assert report["score"] >= vuln_report["score"]
