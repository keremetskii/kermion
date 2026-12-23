"""Tests for CF-058 Bi-Temporal Graph Replay time-slider in air-gapped HTML dossier."""

from __future__ import annotations

from kermion.engine import KermionEngine
from kermion.models import EntityType, TLPLevel
from kermion.reporting.html_report import render_interactive_html_report
from kermion.storage import DualGraphStore


def test_html_dossier_includes_temporal_graph_replay_slider_and_stays_xss_safe() -> None:
    store = DualGraphStore(":memory:")
    try:
        engine = KermionEngine(store=store)
        inv = engine.start_investigation(
            title="Temporal Replay Case",
            objective="Verify bi-temporal graph replay slider and XSS safety.",
            seed_type=EntityType.DOMAIN,
            seed_value="staging-c2.example",
            tlp_level=TLPLevel.CLEAR,
        )
        engine.ingest_local_text(
            inv.id,
            "Stage 1 registered staging-c2.example then rotated to 45.133.1.80 exploiting CVE-2026-123890.",
            source_label="timeline_feed",
        )

        html_out = render_interactive_html_report(store, inv.id)
        assert 'id="timeSlider"' in html_out
        assert 'id="replayPlayBtn"' in html_out
        assert 'id="timeReadout"' in html_out
        assert "function toggleReplay()" in html_out
        assert "function onTimeSlider(" in html_out
        assert '"timeline":' in html_out
        assert '"first_seen":' in html_out
        # Strict XSS invariant: ZERO innerHTML usage anywhere in rendered HTML report
        assert "innerHTML" not in html_out
    finally:
        store.close()
