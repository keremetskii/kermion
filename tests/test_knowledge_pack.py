"""Tests for the embedded offline CTI Knowledge Pack (ATT&CK, ATLAS, FSF, CWE) & MCP tool."""

from __future__ import annotations

from click.testing import CliRunner

from kermion.cli import main as cli_main
from kermion.knowledge import KnowledgePack
from kermion.mcp_server import KermionMCPServer
from kermion.storage import DualGraphStore


def test_knowledge_pack_sha256_provenance_and_lookup() -> None:
    pack = KnowledgePack()
    ok, errs = pack.verify_integrity()
    assert ok is True, f"Integrity errors: {errs}"
    stats = pack.stats()
    assert stats["total_entries"] >= 45
    assert set(stats["by_source"].keys()) == {"attack", "atlas", "fsf", "cwe"}

    # Exact ID matches across all 4 packs
    assert pack.get("T1539") is not None
    assert pack.get("AML.T0051") is not None
    assert pack.get("FSF-CYBER-01") is not None
    assert pack.get("CWE-918") is not None

    # Keyword searches
    ssrf_hits = pack.lookup("NAT64 6to4 SSRF metadata")
    assert ssrf_hits and ssrf_hits[0].entry.id == "CWE-918"

    distill_hits = pack.lookup("model distillation extraction", source="atlas")
    assert distill_hits and distill_hits[0].entry.id == "AML.T0024"

    fsf_hits = pack.lookup("autonomous cyber exploitation", source="fsf")
    assert fsf_hits and fsf_hits[0].entry.id == "FSF-CYBER-01"


def test_knowledge_cli_and_mcp_tool() -> None:
    runner = CliRunner()
    r1 = runner.invoke(cli_main, ["knowledge", "--verify"])
    assert r1.exit_code == 0, r1.output
    assert "VERIFIED" in r1.output

    r2 = runner.invoke(cli_main, ["knowledge", "prompt injection", "--source", "atlas", "--json-out"])
    assert r2.exit_code == 0, r2.output
    assert "AML.T0051" in r2.output

    store = DualGraphStore(":memory:")
    try:
        srv = KermionMCPServer(store=store)
        tools_resp = srv.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
        tool_names = [t["name"] for t in tools_resp["result"]["tools"]]
        assert "knowledge_lookup" in tool_names

        call_resp = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "knowledge_lookup", "arguments": {"query": "ClickFix", "source": "attack"}},
            }
        )
        sc = call_resp["result"]["structuredContent"]
        assert sc["count"] >= 1
        assert sc["hits"][0]["id"] == "T1204.002"
    finally:
        store.close()
