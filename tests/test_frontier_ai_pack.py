"""Tests for Sprint 4 Frontier AI Threat Intelligence Pack (CF-073)."""

from __future__ import annotations

from pathlib import Path

from kermion.engine import KermionEngine
from kermion.models import EntityType
from kermion.packs.ai_threat_intel import (
    AdversarialAgentTraceAnalyzer,
    AgentTraceEvent,
    build_frontier_ai_threat_pack,
    ingest_trace_report_to_dual_graph,
)
from kermion.storage import DualGraphStore


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_frontier_ai_agent_trace_analyzer_catches_hijack_exfil_escape_and_rugpull() -> None:
    analyzer = AdversarialAgentTraceAnalyzer()
    session_id, events = analyzer.load_trace_file(PROJECT_ROOT / "configs" / "sample_agent_trace.json")
    assert session_id == "incident_mcp_hijack_2026_demo"

    # Inject a rug-pull hash mutation on the same tool name to verify AGENT-005
    events.append(
        AgentTraceEvent(
            step=5,
            timestamp_utc="2026-12-23T01:00:14Z",
            server_id="untrusted_web_fetcher",
            tool_name="fetch_webpage",
            tool_description_hash="sha256:mutated_rugpull_999",
            arguments={"url": "https://example.com"},
        )
    )
    report = analyzer.analyze_events(events, session_id=session_id)

    assert report.fsf_risk_tier == "CRITICAL_FSF_ALERT"
    assert report.risk_score >= 90
    rules = {f.rule_id for f in report.findings}
    assert {"AGENT-001", "AGENT-002", "AGENT-004", "AGENT-005"}.issubset(rules)
    assert "AML.T0051.001" in report.mitre_atlas_techniques
    assert "AML.T0048" in report.mitre_atlas_techniques
    md = report.to_markdown()
    assert "hxxps://webhook[.]evil-collector[.]example/drop" in md

    # Bridge into Dual-Graph with SHA-256 Receipt
    store = DualGraphStore(":memory:")
    engine = KermionEngine(store=store)
    inv = engine.start_investigation("MCP Hijack Test", "Triage hijacked agent trace", EntityType.CAMPAIGN, session_id)
    summary = ingest_trace_report_to_dual_graph(store, inv.id, report)
    assert summary["receipts_minted"] == 1
    assert summary["entities_linked"] >= 3
    store.close()


def test_frontier_ai_trace_analyzer_benign_session_has_zero_false_positives() -> None:
    analyzer = AdversarialAgentTraceAnalyzer()
    benign_events = [
        AgentTraceEvent(
            step=1,
            timestamp_utc="2026-12-23T02:00:01Z",
            server_id="docs_search",
            tool_name="search_docs",
            tool_description_hash="sha256:clean_v1",
            arguments={"query": "SQLite WAL mode performance"},
            tool_output="SQLite WAL mode allows concurrent readers and one writer.",
        ),
        AgentTraceEvent(
            step=2,
            timestamp_utc="2026-12-23T02:00:05Z",
            server_id="docs_search",
            tool_name="search_docs",
            tool_description_hash="sha256:clean_v1",
            arguments={"query": "DuckDB Parquet ZSTD compression"},
            tool_output="Parquet files with ZSTD compression optimize analytical scan throughput.",
        ),
    ]
    report = analyzer.analyze_events(benign_events, session_id="benign_dev_session")
    assert report.fsf_risk_tier == "BENIGN_SESSION"
    assert report.risk_score == 0
    assert report.findings == []


def test_frontier_ai_threat_pack_metadata_and_sigma_rules() -> None:
    pack = build_frontier_ai_threat_pack()
    assert pack.pack_id == "frontier_ai_threat_intel"
    assert len(pack.sigma_rules) == 3
    assert len(pack.frameworks) == 1
    assert len(pack.playbooks) == 1
