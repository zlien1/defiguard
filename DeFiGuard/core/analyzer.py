from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from config import ASSET_FUNCTION_KEYWORDS


def _loc(node: dict | None) -> dict:
    if not node:
        return {"start": {"line": 0, "column": 0}, "end": {"line": 0, "column": 0}}
    return node.get("loc") or {"start": {"line": 0, "column": 0}, "end": {"line": 0, "column": 0}}


def _line(node: dict | None) -> int:
    return _loc(node).get("start", {}).get("line", 0)


def walk(node: Any, node_type: str | None = None) -> list[dict]:
    """Depth-first traversal; optionally filter by node type."""
    results: list[dict] = []
    if isinstance(node, dict):
        if node_type is None or node.get("type") == node_type:
            if node_type is not None:
                results.append(node)
        for value in node.values():
            results.extend(walk(value, node_type))
    elif isinstance(node, list):
        for item in node:
            results.extend(walk(item, node_type))
    return results


def get_block_statements(body: dict | None) -> list[dict]:
    if not body:
        return []
    if body.get("type") == "Block":
        return body.get("statements") or []
    return [body]


def expr_to_str(expr: dict | None) -> str:
    if not expr:
        return ""
    t = expr.get("type")
    if t == "Identifier":
        return expr.get("name", "")
    if t == "MemberAccess":
        base = expr_to_str(expr.get("expression"))
        member = expr.get("memberName", "")
        return f"{base}.{member}" if base else member
    if t == "FunctionCall":
        callee = expr_to_str(expr.get("expression"))
        args = ", ".join(expr_to_str(a) for a in (expr.get("arguments") or []))
        return f"{callee}({args})"
    if t == "IndexAccess":
        base = expr_to_str(expr.get("base"))
        index = expr_to_str(expr.get("index"))
        return f"{base}[{index}]"
    if t == "UnaryOperation":
        op = expr.get("operator", "")
        sub = expr_to_str(expr.get("subExpression"))
        return f"{op}{sub}"
    if t == "BinaryOperation":
        left = expr_to_str(expr.get("left"))
        right = expr_to_str(expr.get("right"))
        op = expr.get("operator", "")
        return f"{left} {op} {right}"
    if t == "NumberLiteral":
        return str(expr.get("number", ""))
    if t == "BooleanLiteral":
        return str(expr.get("value", ""))
    if t == "StringLiteral":
        return expr.get("value", "")
    if t == "ElementaryTypeName":
        return expr.get("name", "")
    return t or "unknown"


def is_low_level_call(member_name: str) -> bool:
    return member_name in {"call", "delegatecall", "callcode", "staticcall"}


def is_dangerous_transfer(member_name: str) -> bool:
    return member_name in {"transfer", "send"}


def is_value_call(expr: dict) -> bool:
    if expr.get("type") != "FunctionCall":
        return False
    callee = expr.get("expression") or {}
    if callee.get("type") == "MemberAccess":
        member = callee.get("memberName", "")
        if member == "value":
            base = callee.get("expression") or {}
            if base.get("type") == "MemberAccess" and base.get("memberName") == "call":
                return True
        if is_low_level_call(member):
            names = callee.get("names") or []
            if "value" in names:
                return True
            for arg in expr.get("arguments") or []:
                if arg.get("type") == "NameValueList":
                    for item in arg.get("names") or []:
                        if item.get("name") == "value":
                            return True
    return False


def is_external_call_expr(expr: dict) -> bool:
    if expr.get("type") != "FunctionCall":
        return False
    if is_value_call(expr):
        return True
    callee = expr.get("expression") or {}
    if callee.get("type") == "MemberAccess":
        member = callee.get("memberName", "")
        if is_dangerous_transfer(member) or is_low_level_call(member):
            return True
    return False


def is_state_write_stmt(stmt: dict, state_names: set[str]) -> bool:
    t = stmt.get("type")
    if t == "ExpressionStatement":
        expr = stmt.get("expression") or {}
        return _is_state_write_expr(expr, state_names)
    if t == "VariableDeclarationStatement":
        return False
    return False


def _is_state_write_expr(expr: dict, state_names: set[str]) -> bool:
    t = expr.get("type")
    if t == "Assignment":
        lhs = expr.get("leftHandSide") or {}
        return _targets_state(lhs, state_names)
    if t == "BinaryOperation" and expr.get("operator") in {"=", "+=", "-=", "*=", "/="}:
        return _targets_state(expr.get("left") or {}, state_names)
    return False


def _targets_state(expr: dict, state_names: set[str]) -> bool:
    t = expr.get("type")
    if t == "Identifier":
        return expr.get("name", "") in state_names
    if t == "IndexAccess":
        base = expr.get("base") or {}
        if base.get("type") == "Identifier" and base.get("name", "") in state_names:
            return True
        base_name = expr_to_str(base)
        return any(name in base_name for name in state_names)
    if t == "MemberAccess":
        return _targets_state(expr.get("expression") or {}, state_names)
    return False


def is_reentrancy_pattern(stmt: dict, state_names: set[str]) -> bool:
    expr = _stmt_expr(stmt)
    if not expr:
        return False
    if expr.get("type") == "Assignment":
        lhs = expr.get("leftHandSide") or {}
        rhs = expr_to_str(expr.get("rightHandSide"))
        if lhs.get("type") == "Identifier" and lhs.get("name") == "owner":
            return True
        if "balance" in expr_to_str(lhs) and "-=" in rhs or expr.get("operator") == "-=":
            return True
    if expr.get("type") == "BinaryOperation":
        op = expr.get("operator", "")
        left_str = expr_to_str(expr.get("left"))
        if op in {"=", "-=", "+="}:
            if "balance" in left_str:
                return True
            if left_str.strip() == "owner" or left_str.endswith(".owner"):
                return True
            if _targets_state(expr.get("left") or {}, state_names):
                return True
    return False


def _stmt_expr(stmt: dict) -> dict | None:
    if stmt.get("type") == "ExpressionStatement":
        return stmt.get("expression")
    return None


def collect_calls_in_stmt(stmt: dict) -> list[dict]:
    calls: list[dict] = []
    for node in walk(stmt, "FunctionCall"):
        calls.append(node)
    return calls


@dataclass
class ContractInfo:
    name: str
    kind: str
    line: int
    bases: list[str] = field(default_factory=list)
    has_ownable: bool = False


@dataclass
class FunctionInfo:
    name: str
    contract: str
    visibility: str
    state_mutability: str
    line: int
    modifiers: list[str] = field(default_factory=list)
    is_asset_function: bool = False
    has_access_control: bool = False


@dataclass
class VariableInfo:
    name: str
    contract: str
    type_name: str
    line: int
    is_state: bool = False


@dataclass
class ModifierInfo:
    name: str
    contract: str
    line: int


@dataclass
class EventInfo:
    name: str
    contract: str
    line: int


@dataclass
class CallInfo:
    caller_function: str
    caller_contract: str
    callee: str
    line: int
    call_type: str


@dataclass
class AnalysisResult:
    contracts: list[ContractInfo] = field(default_factory=list)
    functions: list[FunctionInfo] = field(default_factory=list)
    variables: list[VariableInfo] = field(default_factory=list)
    modifiers: list[ModifierInfo] = field(default_factory=list)
    events: list[EventInfo] = field(default_factory=list)
    calls: list[CallInfo] = field(default_factory=list)
    state_variables: list[VariableInfo] = field(default_factory=list)
    ast: dict = field(default_factory=dict)
    source_path: str = ""

    def state_variable_names(self, contract: str) -> set[str]:
        return {v.name for v in self.state_variables if v.contract == contract}

    def to_dict(self) -> dict:
        return {
            "contracts": [c.__dict__ for c in self.contracts],
            "functions": [f.__dict__ for f in self.functions],
            "variables": [v.__dict__ for v in self.variables],
            "modifiers": [m.__dict__ for m in self.modifiers],
            "events": [e.__dict__ for e in self.events],
            "calls": [c.__dict__ for c in self.calls],
            "state_variables": [v.__dict__ for v in self.state_variables],
        }


class Analyzer:
    """Traverse AST and extract structured analysis data."""

    def analyze(self, ast: dict, source_path: str = "") -> AnalysisResult:
        result = AnalysisResult(ast=ast, source_path=source_path)
        for contract in ast.get("children") or []:
            if contract.get("type") != "ContractDefinition":
                continue
            self._analyze_contract(contract, result)
        return result

    def _analyze_contract(self, contract: dict, result: AnalysisResult) -> None:
        name = contract.get("name", "Unknown")
        bases = [self._base_name(b) for b in (contract.get("baseContracts") or [])]
        has_ownable = any("Ownable" in b or "ownable" in b.lower() for b in bases)
        if not has_ownable:
            has_ownable = any(
                (n.get("name") or "").lower() == "owner"
                for n in walk(contract, "StateVariableDeclaration")
            )

        result.contracts.append(
            ContractInfo(
                name=name,
                kind=contract.get("kind", "contract"),
                line=_line(contract),
                bases=bases,
                has_ownable=has_ownable,
            )
        )

        for sub in contract.get("subNodes") or []:
            st = sub.get("type")
            if st == "FunctionDefinition":
                self._analyze_function(sub, name, result)
            elif st == "ModifierDefinition":
                result.modifiers.append(
                    ModifierInfo(name=sub.get("name", ""), contract=name, line=_line(sub))
                )
            elif st in {"StateVariableDeclaration", "VariableDeclaration"}:
                self._analyze_variable(sub, name, True, result)
            elif st == "EventDefinition":
                result.events.append(
                    EventInfo(name=sub.get("name", ""), contract=name, line=_line(sub))
                )

    def _analyze_function(self, func: dict, contract: str, result: AnalysisResult) -> None:
        fname = func.get("name") or "<constructor>"
        modifiers = [m.get("name", "") for m in (func.get("modifiers") or [])]
        lower_name = fname.lower()
        is_asset = any(kw in lower_name for kw in ASSET_FUNCTION_KEYWORDS)
        has_ac = self._has_access_control(func, contract, result, modifiers)

        finfo = FunctionInfo(
            name=fname,
            contract=contract,
            visibility=func.get("visibility") or "default",
            state_mutability=func.get("stateMutability") or "nonpayable",
            line=_line(func),
            modifiers=modifiers,
            is_asset_function=is_asset,
            has_access_control=has_ac,
        )
        result.functions.append(finfo)
        self._extract_calls(func, contract, fname, result)

    def _has_access_control(
        self, func: dict, contract: str, result: AnalysisResult, modifiers: list[str]
    ) -> bool:
        ac_modifiers = {"onlyowner", "only_owner", "onlyadmin", "onlyrole", "auth"}
        if any(m.lower().replace(" ", "") in ac_modifiers or "only" in m.lower() for m in modifiers):
            return True
        if func.get("visibility") in {"private", "internal"}:
            return True
        contract_info = next((c for c in result.contracts if c.name == contract), None)
        if contract_info and contract_info.has_ownable and "owner" in modifiers:
            return True
        return False

    def _analyze_variable(
        self, var_node: dict, contract: str, is_state: bool, result: AnalysisResult
    ) -> None:
        for var in var_node.get("variables") or [var_node]:
            vname = var.get("name") or var_node.get("name")
            if not vname:
                continue
            type_name = self._type_name(var.get("typeName") or var_node.get("typeName"))
            vinfo = VariableInfo(
                name=vname,
                contract=contract,
                type_name=type_name,
                line=_line(var_node),
                is_state=is_state,
            )
            result.variables.append(vinfo)
            if is_state:
                result.state_variables.append(vinfo)

    def _extract_calls(self, func: dict, contract: str, fname: str, result: AnalysisResult) -> None:
        body = func.get("body")
        for call_node in walk(body, "FunctionCall"):
            callee = expr_to_str(call_node.get("expression"))
            call_type = self._classify_call(call_node)
            result.calls.append(
                CallInfo(
                    caller_function=fname,
                    caller_contract=contract,
                    callee=callee,
                    line=_line(call_node),
                    call_type=call_type,
                )
            )

    def _classify_call(self, call_node: dict) -> str:
        if is_value_call(call_node):
            return "value_call"
        expr = call_node.get("expression") or {}
        if expr.get("type") == "MemberAccess":
            member = expr.get("memberName", "")
            if is_dangerous_transfer(member):
                return "dangerous_transfer"
            if is_low_level_call(member):
                return "low_level_call"
        return "normal"

    def _type_name(self, type_node: dict | None) -> str:
        if not type_node:
            return "unknown"
        if type_node.get("type") == "ElementaryTypeName":
            return type_node.get("name", "")
        if type_node.get("type") == "UserDefinedTypeName":
            return type_node.get("namePath") or type_node.get("name", "")
        if type_node.get("type") == "Mapping":
            return "mapping"
        return type_node.get("type", "unknown")

    def _base_name(self, base: dict) -> str:
        ref = base.get("baseName") or {}
        return ref.get("namePath") or ref.get("name") or ""
