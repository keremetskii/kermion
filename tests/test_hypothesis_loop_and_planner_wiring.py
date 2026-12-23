"""Tests for Active Hypothesis-Driven ACH Loop, RSI Dynamic Tail Wiring, Telemetry & MCP Workflow Tools."""

from __future__ import annotations

import json
from pathlib import Path
import zipfile

from kermion.engine import KermionEngine
from kermion.evidence_bundle import export_evidence_bundle_zip, verify_evidence_bundle_zip
from kermion.hypothesis_loop import HypothesisDrivenACHOrchestrator
from kermion.llm import LLMRouter, LLMRouterConfig
from kermion.llm_planner import AutonomousLLMPlanner
from kermion.mcp_server import KermionMCPServer
from kermion.models import EntityType, TLPLevel
from kermion.rsi import RSILessonStore
from kermion.storage import DualGraphStore


def test_hypothesis_driven_ach_loop_identifies_gaps_and_wires_rsi_dynamic_tail(tmp_path: Path) -> None:
    store = DualGraphStore(tmp_path / "hyp.db")
    try:
        engine = KermionEngine(store=store)
        inv = engine.start_investigation(
            title="Active ACH Gap Case",
            objective="Test hypothesis-driven pivoting on Hetzner VPS + Cloudflare CDN.",
            seed_type=EntityType.IP,
            seed_value="45.133.1.42",
            tlp_level=TLPLevel.CLEAR,
        )
        engine.ingest_local_text(
            inv.id,
            "Observed 45.133.1.42 behind Cloudflare edge 104.21.14.12 on AS24940 (Hetzner Online GmbH) linked to C2 traffic.",
            source_label="initial_note",
        )
        engine.run_autonomous_loop(inv.id)

        # Admit an evidence-grounded RSI lesson so planner pulls it into system_dynamic_tail
        receipts = store.get_investigation_receipts(inv.id)
        rsi = RSILessonStore(store=store)
        rsi.admit_lesson(
            investigation_id=inv.id,
            cue="Encountering Hetzner VPS or Cloudflare CDN edge during IP pivot",
            action="Prioritize independent passive TLS cert and OTX corroboration instead of subnet expansion.",
            evidence_receipt_id=receipts[0].id,
            domain_tag="pivot_hygiene",
        )

        # 1. Deterministic orchestrator proposes concrete ACH gaps & next pivot
        orch = HypothesisDrivenACHOrchestrator()
        step = orch.assess_and_propose_step(store, inv.id)
        assert len(step.ach.ranked_hypotheses) == 3
        assert step.gaps, "Expected ranked Information-Gain Gaps (CDN unwrap / tie / single origin)"
        assert step.recommended_entity == "45.133.1.42"
        assert step.recommended_connector in ("virustotal_passive", "alienvault_otx", "shodan_api", "shodan_internetdb", "rdap")

        # 2. AutonomousLLMPlanner passes live ACH status + nonce-framed RSI dynamic tail while keeping static prefix clean
        captured_prompts: list[tuple[str, str]] = []

        def _mock_transport(model: str, eff_sys: str, messages: list[dict[str, str]], temp: float):
            captured_prompts.append((eff_sys, messages[-1]["content"]))
            resp_json = json.dumps(
                {
                    "working_hypothesis": "H1 vs H2 VPS tie",
                    "evidence_gap": "Need independent OTX corroboration",
                    "entity_value": "45.133.1.42",
                    "connector_name": "alienvault_otx",
                    "rationale": "Break ACH tie with independent passive telemetry",
                    "stop_investigation": False,
                }
            )
            return resp_json, 220, 45

        router = LLMRouter(
            config=LLMRouterConfig(fast_model="ollama/qwen2.5:7b"),
            transport_override=_mock_transport,
        )
        planner = AutonomousLLMPlanner(router=router, rsi_mode="inject")
        ent = [e for e in store.get_investigation_entities(inv.id) if e.canonical_value == "45.133.1.42"][0]
        decision = planner.choose_next_intent(
            store,
            inv.id,
            candidates=[(ent, 0, ["alienvault_otx", "shodan_api"])],
        )
        assert decision is not None
        assert decision.entity_value == "45.133.1.42"
        assert decision.connector_name == "alienvault_otx"
        assert "[PRIOR_OUTCOMES_START nonce=" in captured_prompts[0][0]
        assert "live_ach_status" in captured_prompts[0][1]

        telem = planner.get_telemetry_summary()
        assert telem["total_calls"] == 1
        assert telem["total_sys_static_bytes"] > 0
        assert telem["total_sys_dynamic_bytes"] > 0

        # 3. Export ZIP bundle including llm_telemetry.json and verify intact
        out_zip = tmp_path / "case_with_telem.zip"
        exp = export_evidence_bundle_zip(store, inv.id, out_zip, ach=step.ach, telemetry_summary=telem)
        ver = verify_evidence_bundle_zip(out_zip, expected_archive_sha256=exp.archive_sha256)
        assert ver.ok is True
        with zipfile.ZipFile(out_zip, "r") as zf:
            assert "llm_telemetry.json" in zf.namelist()
    finally:
        store.close()


def test_mcp_workflow_tools_propose_hypothesis_step_and_export_bundle(tmp_path: Path) -> None:
    store = DualGraphStore(tmp_path / "mcp_wf.db")
    try:
        engine = KermionEngine(store=store)
        inv = engine.start_investigation(
            title="MCP Workflow Case",
            objective="Investigate suspicious stealer C2.",
            seed_type=EntityType.DOMAIN,
            seed_value="stealer-panel.example",
            tlp_level=TLPLevel.GREEN,
        )
        engine.ingest_local_text(
            inv.id,
            "Observed stealer-panel.example resolving to 45.133.1.88 with malicious=7 hits.",
            source_label="soc_alert",
        )

        srv = KermionMCPServer(store=store, tlp_max=TLPLevel.GREEN)
        r1 = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "propose_hypothesis_driven_step", "arguments": {"investigation_id": inv.id}},
            }
        )
        sc1 = r1["result"]["structuredContent"]
        assert len(sc1["ranked_hypotheses"]) == 3
        assert sc1["information_gain_gaps"]

        out_zip = tmp_path / "mcp_exported.zip"
        r2 = srv.handle_request(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "export_evidence_bundle",
                    "arguments": {"investigation_id": inv.id, "out_zip": str(out_zip)},
                },
            }
        )
        sc2 = r2["result"]["structuredContent"]
        assert sc2["verified"] is True
        assert len(sc2["archive_sha256"]) == 64
        assert out_zip.is_file()
    finally:
        store.close()
