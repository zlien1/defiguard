from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from core.analyzer import (
    AnalysisResult,
    collect_calls_in_stmt,
    expr_to_str,
    get_block_statements,
    is_dangerous_transfer,
    is_external_call_expr,
    is_low_level_call,
    is_reentrancy_pattern,
    is_state_write_stmt,
    is_value_call,
    walk,
    _line,
)


@dataclass
class RiskFinding:
    rule_id: str
    rule_name: str
    severity: str
    message: str
    function: str = ""
    contract: str = ""
    line: int = 0
    target: str = ""
    detail: str = ""
    weight: int = 0

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "message": self.message,
            "function": self.function,
            "contract": self.contract,
            "line": self.line,
            "target": self.target,
            "detail": self.detail,
            "weight": self.weight,
        }


class BaseRule(ABC):
    id: str = "RULE000"
    name: str = "Base Rule"
    description: str = ""
    severity: str = "Medium"
    weight: int = 10

    @abstractmethod
    def detect(self, analysis: AnalysisResult) -> list[RiskFinding]:
        raise NotImplementedError


class Rule001DangerousTransfer(BaseRule):
    """Detect .transfer(), .send(), .call{value:}."""

    id = "RULE001"
    name = "Dangerous Transfer"
    description = "Detect .transfer(), .send(), and .call{value:} usage"
    severity = "Medium"
    weight = 10

    def detect(self, analysis: AnalysisResult) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for contract in walk(analysis.ast, "ContractDefinition"):
            cname = contract.get("name", "")
            for func in walk(contract, "FunctionDefinition"):
                fname = func.get("name") or "<constructor>"
                for call in walk(func.get("body"), "FunctionCall"):
                    if is_value_call(call):
                        inner = call.get("expression") or {}
                        base = inner.get("expression") or {}
                        target = expr_to_str(base.get("expression") if base.get("type") == "MemberAccess" else base)
                        findings.append(
                            RiskFinding(
                                rule_id=self.id,
                                rule_name=self.name,
                                severity=self.severity,
                                message="Dangerous ETH transfer via .call{value:}",
                                function=fname,
                                contract=cname,
                                line=_line(call),
                                target=target,
                                detail=f"{target}.call{{value: ...}}",
                                weight=self.weight,
                            )
                        )
                        continue
                    expr = call.get("expression") or {}
                    if expr.get("type") != "MemberAccess":
                        continue
                    member = expr.get("memberName", "")
                    target = expr_to_str(expr.get("expression"))
                    if is_dangerous_transfer(member):
                        findings.append(
                            RiskFinding(
                                rule_id=self.id,
                                rule_name=self.name,
                                severity=self.severity,
                                message=f"Dangerous ETH transfer via .{member}()",
                                function=fname,
                                contract=cname,
                                line=_line(call),
                                target=target,
                                detail=f"{target}.{member}()",
                                weight=self.weight,
                            )
                        )
        return findings


class Rule002LowLevelCall(BaseRule):
    """Detect low-level .call(), .delegatecall(), .callcode(), .staticcall()."""

    id = "RULE002"
    name = "Low Level Call"
    description = "Detect low-level external calls"
    severity = "High"
    weight = 30

    def detect(self, analysis: AnalysisResult) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        seen: set[tuple] = set()
        for contract in walk(analysis.ast, "ContractDefinition"):
            cname = contract.get("name", "")
            for func in walk(contract, "FunctionDefinition"):
                fname = func.get("name") or "<constructor>"
                for call in walk(func.get("body"), "FunctionCall"):
                    expr = call.get("expression") or {}
                    if expr.get("type") != "MemberAccess":
                        continue
                    member = expr.get("memberName", "")
                    if not is_low_level_call(member):
                        continue
                    target = expr_to_str(expr.get("expression"))
                    key = (cname, fname, _line(call), member)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        RiskFinding(
                            rule_id=self.id,
                            rule_name=self.name,
                            severity=self.severity,
                            message=f"Low-level call .{member}() detected",
                            function=fname,
                            contract=cname,
                            line=_line(call),
                            target=target,
                            detail=f"{target}.{member}()",
                            weight=self.weight,
                        )
                    )
        return findings


class Rule003CEIViolation(BaseRule):
    """Detect external call followed by state variable write (CEI violation)."""

    id = "RULE003"
    name = "CEI Violation"
    description = "External call before state variable modification"
    severity = "High"
    weight = 25

    def detect(self, analysis: AnalysisResult) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for contract in walk(analysis.ast, "ContractDefinition"):
            cname = contract.get("name", "")
            state_names = analysis.state_variable_names(cname)
            for func in walk(contract, "FunctionDefinition"):
                fname = func.get("name") or "<constructor>"
                stmts = get_block_statements(func.get("body"))
                ext_idx = None
                write_idx = None
                for i, stmt in enumerate(stmts):
                    calls = collect_calls_in_stmt(stmt)
                    if any(is_external_call_expr(c) for c in calls):
                        ext_idx = i if ext_idx is None else ext_idx
                    if is_state_write_stmt(stmt, state_names):
                        write_idx = i
                if ext_idx is not None and write_idx is not None and ext_idx < write_idx:
                    findings.append(
                        RiskFinding(
                            rule_id=self.id,
                            rule_name=self.name,
                            severity=self.severity,
                            message="Checks-Effects-Interactions violation: external call before state write",
                            function=fname,
                            contract=cname,
                            line=_line(func),
                            target=",".join(sorted(state_names)) or "state",
                            detail=f"External call at statement {ext_idx + 1}, state write at {write_idx + 1}",
                            weight=self.weight,
                        )
                    )
        return findings


class Rule004Reentrancy(BaseRule):
    """Detect possible reentrancy: external call before balance/owner/mapping update."""

    id = "RULE004"
    name = "Reentrancy Risk"
    description = "Possible reentrancy after external call"
    severity = "Critical"
    weight = 40

    def detect(self, analysis: AnalysisResult) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for contract in walk(analysis.ast, "ContractDefinition"):
            cname = contract.get("name", "")
            state_names = analysis.state_variable_names(cname)
            for func in walk(contract, "FunctionDefinition"):
                fname = func.get("name") or "<constructor>"
                stmts = get_block_statements(func.get("body"))
                ext_idx = None
                reentry_idx = None
                for i, stmt in enumerate(stmts):
                    calls = collect_calls_in_stmt(stmt)
                    if any(is_external_call_expr(c) for c in calls):
                        ext_idx = i if ext_idx is None else ext_idx
                    if is_reentrancy_pattern(stmt, state_names):
                        reentry_idx = i
                if ext_idx is not None and reentry_idx is not None and ext_idx < reentry_idx:
                    findings.append(
                        RiskFinding(
                            rule_id=self.id,
                            rule_name=self.name,
                            severity=self.severity,
                            message="Possible Reentrancy: state update after external call",
                            function=fname,
                            contract=cname,
                            line=_line(func),
                            target=fname,
                            detail=f"External call at stmt {ext_idx + 1}, sensitive update at stmt {reentry_idx + 1}",
                            weight=self.weight,
                        )
                    )
        return findings


class Rule005AccessControl(BaseRule):
    """Detect asset transfer functions missing access control."""

    id = "RULE005"
    name = "Missing Access Control"
    description = "Asset transfer function without owner/onlyOwner protection"
    severity = "High"
    weight = 20

    def detect(self, analysis: AnalysisResult) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for func in analysis.functions:
            if not func.is_asset_function:
                continue
            if func.visibility not in {"public", "external"}:
                continue
            if func.has_access_control:
                continue
            findings.append(
                RiskFinding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    message="Missing Access Control on asset transfer function",
                    function=func.name,
                    contract=func.contract,
                    line=func.line,
                    target=func.name,
                    detail=f"Public asset function '{func.name}' has no onlyOwner/owner modifier",
                    weight=self.weight,
                )
            )
        return findings


class Rule006AssetFunctions(BaseRule):
    """Identify and report asset-related functions (informational)."""

    id = "RULE006"
    name = "Asset Transfer Functions"
    description = "Identify withdraw/transfer/claim/mint/burn/swap/deposit/redeem functions"
    severity = "Info"
    weight = 0

    def detect(self, analysis: AnalysisResult) -> list[RiskFinding]:
        findings: list[RiskFinding] = []
        for func in analysis.functions:
            if not func.is_asset_function:
                continue
            findings.append(
                RiskFinding(
                    rule_id=self.id,
                    rule_name=self.name,
                    severity=self.severity,
                    message=f"Asset-related function identified: {func.name}",
                    function=func.name,
                    contract=func.contract,
                    line=func.line,
                    target=func.name,
                    detail=f"visibility={func.visibility}, mutability={func.state_mutability}",
                    weight=self.weight,
                )
            )
        return findings


def get_all_rules() -> list[BaseRule]:
    return [
        Rule001DangerousTransfer(),
        Rule002LowLevelCall(),
        Rule003CEIViolation(),
        Rule004Reentrancy(),
        Rule005AccessControl(),
        Rule006AssetFunctions(),
    ]
