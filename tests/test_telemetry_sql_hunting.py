"""Tests for Large-Scale DuckDB + Parquet SQL Threat Hunting Engine (CF-072)."""

from __future__ import annotations

from pathlib import Path

import pytest

pytest.importorskip("duckdb")

from kermion.engine import KermionEngine
from kermion.models import EntityType, ExplorationNodeType
from kermion.storage import DualGraphStore
from kermion.telemetry import (
    DuckDBTelemetryHunter,
    export_bigquery_sql_bundle,
    generate_ai_telemetry_parquet,
    ingest_hunt_findings_to_dual_graph,
    render_hunt_scorecard_markdown,
)


def test_duckdb_parquet_ai_hunting_catches_all_4_campaigns_with_zero_hard_negative_fps(tmp_path: Path) -> None:
    pq = tmp_path / "ai_logs_50k.parquet"
    stats = generate_ai_telemetry_parquet(pq, total_rows=50_000, seed=7)
    assert stats.total_rows == 50_000
    assert pq.exists() and stats.file_size_mb > 0

    hunter = DuckDBTelemetryHunter()
    report = hunter.run_parquet_suite(pq, run_recursive_pivot=True)

    assert report.total_rows_scanned == 50_000
    assert len(report.results) == 4

    by_id = {r.hunt.hunt_id: r for r in report.results}
    # Verify every campaign achieves high precision & recall with ZERO hard-negative false positives
    for hid in ("HUNT-AI-001", "HUNT-AI-002", "HUNT-AI-003", "HUNT-AI-004"):
        res = by_id[hid]
        assert res.eval_metrics is not None
        assert res.eval_metrics.precision == 1.0, f"{hid} precision={res.eval_metrics.precision}, flagged={res.flagged_accounts}"
        assert res.eval_metrics.recall == 1.0, f"{hid} recall={res.eval_metrics.recall}, fn={res.eval_metrics.false_negatives}"
        assert res.eval_metrics.hard_negative_fps == 0, f"{hid} tripped hard negative!"

    assert report.overall_precision == 1.0
    assert report.overall_recall == 1.0
    assert report.total_hard_negative_fps == 0

    # Verify WITH RECURSIVE 2-hop pivot discovers BOTH Hop-1 (fingerprint) AND Hop-2 (shared relay IP) sleepers!
    sleeper_by_id = {sp.account_id: sp for sp in report.sleeper_pivots}
    assert {"acct_sleeper_00", "acct_sleeper_01", "acct_sleeper_02"}.issubset(set(sleeper_by_id))
    assert sleeper_by_id["acct_sleeper_00"].min_hop == 1
    assert sleeper_by_id["acct_sleeper_02"].min_hop == 2
    assert sleeper_by_id["acct_sleeper_02"].discovery_reason == "shared_ip"

    md = render_hunt_scorecard_markdown(report)
    assert "HUNT-AI-001" in md and "AML.T0024" in md and "Hard-Negative False Positives" in md


def test_bigquery_sql_export_and_dual_graph_bridge(tmp_path: Path) -> None:
    # 1. Verify BigQuery Standard SQL dialect export
    bq_dir = tmp_path / "bq_sql"
    files = export_bigquery_sql_bundle(bq_dir, table_ref="`prod-sec.ai_logs.inference_events`")
    assert len(files) == 4
    combined = "\n".join(f.read_text(encoding="utf-8") for f in files)
    assert "`prod-sec.ai_logs.inference_events`" in combined
    assert "TIMESTAMP_DIFF(" in combined
    assert "APPROX_QUANTILES(" in combined
    assert "FLOAT64" in combined
    assert "EXTRACT(EPOCH" not in combined

    # 2. Verify SQL hunt findings bridge cleanly into Kermion Dual-Graph with SHA-256 Receipts
    pq = tmp_path / "ai_logs_20k.parquet"
    generate_ai_telemetry_parquet(pq, total_rows=20_000, seed=11)
    report = DuckDBTelemetryHunter().run_parquet_suite(pq, run_recursive_pivot=False)

    store = DualGraphStore(":memory:")
    engine = KermionEngine(store=store)
    inv = engine.start_investigation(
        title="AI Misuse Telemetry Hunt",
        objective="Correlate SQL hunt hits into Dual-Graph",
        seed_type=EntityType.DOMAIN,
        seed_value="api.ai-platform.example",
    )
    summary = ingest_hunt_findings_to_dual_graph(store, inv.id, report)
    assert summary["receipts_minted"] == 4
    assert summary["facts_added"] == 4
    assert summary["entities_linked"] >= 8

    receipts = store.get_investigation_receipts(inv.id)
    assert any(r.source_name == "duckdb_sql_hunter" and r.source_reliability == "A" for r in receipts)
    fact_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.FACT)
    assert any("HUNT-AI-001" in str(n.content) for n in fact_nodes)
    store.close()
