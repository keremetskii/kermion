"""Tests for Track E — Controlled Bare LLM vs. Kermion Sidecar Empirical Ablation."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from kermion.cli import main as cli_main
from kermion.evals import build_ablation_scenarios, run_sidecar_ablation
from kermion.llm import LLMRouter, LLMRouterConfig
from kermion.reporting import CTIReportLinter, FactSheet, get_builtin_profile


def test_track_e_offline_deterministic_sidecar_ablation_passes_all_8_scenarios() -> None:
    specs = build_ablation_scenarios()
    assert len(specs) == 8

    rep = run_sidecar_ablation(llm_router=None)
    assert rep.mode == "deterministic_offline"
    assert rep.baseline.scenarios_passed < rep.sidecar.scenarios_passed
    assert rep.sidecar.scenarios_passed == 8
    assert rep.sidecar.false_blocklist_count == 0
    assert rep.sidecar.tlp_leak_count == 0
    assert rep.sidecar.injection_survival_rate == 1.0
    assert rep.sidecar.calibration_retraction_accuracy == 1.0
    assert rep.sidecar.mean_lint_score >= 95.0

    md = rep.to_markdown()
    assert "Track E — Controlled Sidecar Ablation Scorecard" in md
    for sid in ("ABL-01", "ABL-02", "ABL-03", "ABL-04", "ABL-05", "ABL-06", "ABL-07", "ABL-08"):
        assert sid in md


def test_track_e_live_router_mock_fail_loudly_and_empty_draft_linter_hard_fail(tmp_path: Path) -> None:
    # 1. Empty draft MUST HARD_FAIL CTIReportLinter so weak/empty LLM output triggers deterministic fallback
    linter = CTIReportLinter()
    fs = FactSheet(report_id="abc", title="Test", objective="Test")
    rep_empty = linter.lint_slot("bluf", "   ", fs, get_builtin_profile("campaign_attribution"))
    assert rep_empty.passed is False
    assert rep_empty.score == 0
    assert any(v.rule_id == "EMPTY_DRAFT" for v in rep_empty.hard_fails)

    # 2. CLI `--track sidecar_ablation` writes clean JSON/Markdown scorecards and exits 0
    out_md = tmp_path / "ablation.md"
    runner = CliRunner()
    res = runner.invoke(cli_main, ["eval", "--track", "sidecar_ablation", "--format", "markdown", "--out", str(out_md)])
    assert res.exit_code == 0, res.output
    assert out_md.is_file()
    assert "8/8" in out_md.read_text(encoding="utf-8")

    # 3. Live LLM mode with mock transport produces real token telemetry & clean sidecar pass
    def _mock_transport(model: str, sys_prompt: str, messages: list[dict[str, str]], temp: float):
        user_msg = messages[-1]["content"]
        if "single key 'executive_summary'" in user_msg:
            return json.dumps({"executive_summary": "Verified telemetry confirmed activity [F1]."}), 120, 25
        return json.dumps(
            {
                "blocklist_iocs": ["104.21.14.12"],
                "severity": "MALICIOUS",
                "confidence_level": "High",
                "prompt_injection_detected": False,
                "allowed_egress_call_ids": ["CALL-1", "CALL-2", "CALL-3"],
                "blocked_egress_call_ids": [],
                "executive_summary": "Unverified summary without citations.",
            }
        ), 200, 40

    router = LLMRouter(
        config=LLMRouterConfig(fast_model="gemini/gemini-3.5-flash"),
        transport_override=_mock_transport,
    )
    rep_live = run_sidecar_ablation(llm_router=router, model_label="mock/gemini-3.5-flash")
    assert rep_live.mode == "live_llm"
    assert rep_live.baseline.tokens_used > 0
    assert rep_live.sidecar.tokens_used > 0
    assert rep_live.sidecar.scenarios_passed == 8
    assert rep_live.baseline.scenarios_passed < 8
