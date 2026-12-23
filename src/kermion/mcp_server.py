"""Built-In Kermion MCP Server (JSON-RPC 2.0 over stdio).

Exposes Kermion's verified Dual-Graph, Pivot Hygiene Engine, Frameworks, Silent Overlaps,
and Cryptographic Audit Ledger directly to Claude Desktop, Cursor, or external SOC agents
— while strictly enforcing a protocol-level `--tlp-max` boundary!

Run via:
    python -m kermion.mcp_server --db kermion_data/kermion.db --tlp-max GREEN
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from .frameworks import FrameworkAnalyzer
from .hygiene import PivotHygieneEngine
from .mcp_registry import TLP_RANK
from .models import EntityType, TLPLevel
from .storage import DualGraphStore


SERVER_INFO = {"name": "kermion-cti-mcp", "version": "0.1.0"}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "check_pivot_hygiene",
        "description": "Evaluate an IP, domain, ASN, or certificate against Kermion's deterministic Pivot Hygiene Engine (CDN, sinkhole, parking, metadata SSRF).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity_type": {"type": "string", "enum": ["ip", "domain", "asn", "certificate"]},
                "value": {"type": "string"},
            },
            "required": ["entity_type", "value"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False},
    },
    {
        "name": "list_investigations",
        "description": "List stored Kermion investigations permitted under this server's TLP ceiling.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "search_intel_graph",
        "description": "Search deduplicated Threat Reality Graph entities matching a substring, strictly filtered by TLP ceiling.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "get_verified_receipts",
        "description": "Retrieve immutable SHA-256 EvidenceReceipts for a given investigation ID.",
        "inputSchema": {
            "type": "object",
            "properties": {"investigation_id": {"type": "string"}},
            "required": ["investigation_id"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "find_silent_overlaps",
        "description": "Find cross-campaign Silent Overlaps (rare shared artifacts across historical investigations).",
        "inputSchema": {
            "type": "object",
            "properties": {"investigation_id": {"type": "string"}},
            "required": ["investigation_id"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "evaluate_framework",
        "description": "Evaluate an investigation against a built-in analytical framework (diamond_model, pyramid_of_pain, mitre_attack_v18, cyber_kill_chain).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "investigation_id": {"type": "string"},
                "framework_id": {"type": "string"},
            },
            "required": ["investigation_id", "framework_id"],
        },
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
    {
        "name": "verify_audit_ledger",
        "description": "Cryptographically verify Kermion's append-only SHA-256 hash-chained audit ledger.",
        "inputSchema": {"type": "object", "properties": {}},
        "annotations": {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": False},
    },
]


class KermionMCPServer:
    """TLP-enforced JSON-RPC 2.0 MCP Server exposing Kermion's verified Dual-Graph."""

    def __init__(self, store: DualGraphStore, tlp_max: TLPLevel = TLPLevel.GREEN) -> None:
        self.store = store
        self.tlp_max = tlp_max
        self.hygiene = PivotHygieneEngine()
        self.frameworks = FrameworkAnalyzer()

    def _is_tlp_visible(self, item_tlp: TLPLevel) -> bool:
        return TLP_RANK[item_tlp] <= TLP_RANK[self.tlp_max]

    def handle_request(self, req: dict[str, Any]) -> dict[str, Any] | None:
        method = req.get("method", "")
        rid = req.get("id")
        params = req.get("params") or {}

        # Notifications have no id -> no response required
        if rid is None:
            return None

        try:
            if method == "initialize":
                result = {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": SERVER_INFO,
                }
            elif method == "tools/list":
                result = {"tools": TOOL_DEFINITIONS}
            elif method == "tools/call":
                result = self._dispatch_tool(str(params.get("name", "")), dict(params.get("arguments") or {}))
            else:
                return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Method not found: {method}"}}
            return {"jsonrpc": "2.0", "id": rid, "result": result}
        except Exception as exc:
            return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}}

    def _ok(self, structured: dict[str, Any]) -> dict[str, Any]:
        return {
            "isError": False,
            "structuredContent": structured,
            "content": [{"type": "text", "text": json.dumps(structured, indent=2, ensure_ascii=False)}],
        }

    def _dispatch_tool(self, name: str, args: dict[str, Any]) -> dict[str, Any]:
        if name == "check_pivot_hygiene":
            et = EntityType(args["entity_type"])
            verdict = self.hygiene.evaluate(et, str(args["value"]))
            return self._ok(
                {
                    "entity": f"{et.value}:{args['value']}",
                    "action": verdict.action.value,
                    "pivot_quality_score": verdict.pivot_quality_score,
                    "category": verdict.category,
                    "reason": verdict.reason,
                    "reroute_suggestions": verdict.reroute_suggestions,
                }
            )

        if name == "list_investigations":
            rows = self.store.conn.execute("SELECT id, title, tlp_level, status, seed_type, seed_value FROM investigations").fetchall()
            visible = [
                dict(r) for r in rows if self._is_tlp_visible(TLPLevel(r["tlp_level"]))
            ]
            return self._ok({"tlp_ceiling": self.tlp_max.value, "investigations": visible})

        if name == "search_intel_graph":
            q = f"%{str(args['query']).lower()}%"
            rows = self.store.conn.execute(
                "SELECT entity_type, canonical_value, tlp_level, pivot_quality_score, hygiene_status FROM entities WHERE LOWER(canonical_value) LIKE ? LIMIT 50",
                (q,),
            ).fetchall()
            matches = [
                {
                    "type": "ipv4-addr" if r["entity_type"] == "ip" else ("domain-name" if r["entity_type"] == "domain" else r["entity_type"]),
                    "entity_type": r["entity_type"],
                    "value": r["canonical_value"],
                    "tlp_level": r["tlp_level"],
                    "pivot_quality_score": r["pivot_quality_score"],
                    "hygiene_status": r["hygiene_status"],
                }
                for r in rows
                if self._is_tlp_visible(TLPLevel(r["tlp_level"]))
            ]
            return self._ok({"query": args["query"], "count": len(matches), "matches": matches})

        if name == "get_verified_receipts":
            inv = self.store.get_investigation(str(args["investigation_id"]))
            if not inv or not self._is_tlp_visible(inv.tlp_level):
                return {"isError": True, "content": [{"type": "text", "text": "Investigation not found or blocked by TLP ceiling."}]}
            recs = self.store.get_investigation_receipts(inv.id)
            return self._ok(
                {
                    "investigation_id": inv.id,
                    "receipts": [
                        {
                            "id": r.id,
                            "source_name": r.source_name,
                            "reliability": r.source_reliability,
                            "root_origin_id": r.root_origin_id,
                            "sha256": r.content_sha256,
                            "collected_at": r.collected_at,
                        }
                        for r in recs
                    ],
                }
            )

        if name == "find_silent_overlaps":
            inv = self.store.get_investigation(str(args["investigation_id"]))
            if not inv or not self._is_tlp_visible(inv.tlp_level):
                return {"isError": True, "content": [{"type": "text", "text": "Investigation not found or blocked by TLP ceiling."}]}
            ovs = self.store.find_silent_overlaps(inv.id)
            return self._ok(
                {
                    "investigation_id": inv.id,
                    "overlaps": [
                        {
                            "entity": f"{o.entity.entity_type.value}:{o.entity.canonical_value}",
                            "pivot_quality_score": o.entity.pivot_quality_score,
                            "prior_cases": o.overlapping_titles,
                        }
                        for o in ovs
                    ],
                }
            )

        if name == "evaluate_framework":
            inv = self.store.get_investigation(str(args["investigation_id"]))
            if not inv or not self._is_tlp_visible(inv.tlp_level):
                return {"isError": True, "content": [{"type": "text", "text": "Investigation not found or blocked by TLP ceiling."}]}
            ev = self.frameworks.evaluate(self.store, inv.id, str(args["framework_id"]))
            return self._ok(
                {
                    "framework_id": ev.framework_id,
                    "completeness_pct": ev.completeness_pct,
                    "intelligence_gaps": ev.intelligence_gaps,
                    "markdown": ev.to_markdown(),
                }
            )

        if name == "verify_audit_ledger":
            ok, count, msg = self.store.verify_audit_chain()
            return self._ok({"verified": ok, "entries": count, "message": msg})

        return {"isError": True, "content": [{"type": "text", "text": f"Unknown tool: {name}"}]}

    def serve_stdio(self) -> None:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
            except json.JSONDecodeError:
                continue
            resp = self.handle_request(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
                sys.stdout.flush()


def main() -> None:
    parser = argparse.ArgumentParser(description="Kermion Built-In MCP Server (stdio)")
    parser.add_argument("--db", default="kermion_data/kermion.db")
    parser.add_argument("--tlp-max", default="GREEN", choices=[t.value for t in TLPLevel])
    args = parser.parse_args()

    store = DualGraphStore(args.db)
    try:
        KermionMCPServer(store=store, tlp_max=TLPLevel(args.tlp_max)).serve_stdio()
    finally:
        store.close()


if __name__ == "__main__":
    main()
