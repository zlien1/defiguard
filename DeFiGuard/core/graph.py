from __future__ import annotations

import networkx as nx

from core.analyzer import AnalysisResult


class CallGraph:
    """Build function call graph from analysis result."""

    def __init__(self, analysis: AnalysisResult):
        self.analysis = analysis
        self.graph = nx.DiGraph()

    def build(self) -> nx.DiGraph:
        for func in self.analysis.functions:
            node_id = f"{func.contract}.{func.name}"
            self.graph.add_node(
                node_id,
                contract=func.contract,
                function=func.name,
                is_asset=func.is_asset_function,
                line=func.line,
            )

        for call in self.analysis.calls:
            src = f"{call.caller_contract}.{call.caller_function}"
            dst = call.callee
            if not self.graph.has_node(src):
                self.graph.add_node(src, contract=call.caller_contract, function=call.caller_function)
            self.graph.add_edge(src, dst, call_type=call.call_type, line=call.line)

        return self.graph

    def to_echarts_data(self) -> dict:
        g = self.build()
        categories = []
        contract_set = sorted({d.get("contract", "") for _, d in g.nodes(data=True)})
        cat_map = {c: i for i, c in enumerate(contract_set)}
        for c in contract_set:
            categories.append({"name": c})

        nodes = []
        for node_id, data in g.nodes(data=True):
            nodes.append(
                {
                    "id": node_id,
                    "name": node_id,
                    "symbolSize": 36 if data.get("is_asset") else 24,
                    "category": cat_map.get(data.get("contract", ""), 0),
                    "value": data.get("function", node_id),
                }
            )

        links = []
        for src, dst, data in g.edges(data=True):
            links.append({"source": src, "target": dst, "label": {"show": True, "formatter": data.get("call_type", "")}})

        return {"nodes": nodes, "links": links, "categories": categories}

    def to_dot(self) -> str:
        g = self.build()
        lines = ["digraph CallGraph {"]
        lines.append('  rankdir=LR;')
        lines.append('  node [shape=box];')
        for node_id, data in g.nodes(data=True):
            label = node_id.replace('"', '\\"')
            color = "salmon" if data.get("is_asset") else "lightblue"
            lines.append(f'  "{label}" [style=filled, fillcolor={color}];')
        for src, dst in g.edges():
            lines.append(f'  "{src}" -> "{dst}";')
        lines.append("}")
        return "\n".join(lines)
