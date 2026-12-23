"""Tests for Sprint 1 (E12): Google Gemini LLM routing, Eval Metrics math, and Eval Harness v1."""

from __future__ import annotations

import json
import pytest

from kermion.evals import (
    EvalSuiteRunner,
    compute_binary_metrics,
    compute_fpr_at_tpr,
    compute_pr_auc,
    compute_set_extraction_metrics,
)
from kermion.llm import LLMRouter, LLMRouterConfig, TokenBudget
from kermion.models import TLPLevel


def test_gemini_router_pricing_tlp_reroute_and_structured_json() -> None:
    calls: list[str] = []

    def fake_transport(model: str, system: str, messages: list[dict[str, str]], temp: float):
        calls.append(model)
        return ('```json\n{"verdict": "malicious", "confidence": 0.92}\n```', 1000, 200)

    router = LLMRouter(
        config=LLMRouterConfig(
            planner_model="gemini/gemini-2.5-flash",
            local_fallback_model="ollama/qwen2.5:14b",
        ),
        budget=TokenBudget(max_total_tokens=50_000, max_cost_usd=1.0),
        transport_override=fake_transport,
    )

    # TLP:CLEAR routes to Gemini and computes accurate FinOps pricing & latency
    parsed, resp = router.complete_json(
        system_prompt="Return JSON.",
        user_prompt="Analyze C2",
        required_keys=["verdict", "confidence"],
        tlp=TLPLevel.CLEAR,
        role="planner",
    )
    assert parsed["verdict"] == "malicious"
    assert resp.model == "gemini/gemini-2.5-flash"
    assert resp.tlp_rerouted_to_local is False
    assert resp.latency_ms >= 0.0
    assert router.budget.estimated_cost_usd > 0.0

    # TLP:RED MUST auto-reroute Gemini to local Ollama (zero cloud leakage!)
    resp_red = router.complete(
        system_prompt="Return JSON.",
        user_prompt="Classified TLP:RED victim artifact",
        tlp=TLPLevel.RED,
        role="planner",
    )
    assert resp_red.model == "ollama/qwen2.5:14b"
    assert resp_red.tlp_rerouted_to_local is True
    assert calls == ["gemini/gemini-2.5-flash", "ollama/qwen2.5:14b"]

    # Missing required key raises explicit ValueError
    with pytest.raises(ValueError, match="missing required keys"):
        router.complete_json(
            system_prompt="Return JSON.",
            user_prompt="Missing key check",
            required_keys=["verdict", "nonexistent_field"],
            tlp=TLPLevel.CLEAR,
        )


def test_eval_metrics_mathematical_correctness() -> None:
    # Binary classification + PR-AUC + FPR@95%TPR
    y_true = [True, True, False, True, False, False]
    y_pred = [True, True, False, False, True, False]
    y_scores = [0.95, 0.85, 0.60, 0.55, 0.20, 0.10]

    m = compute_binary_metrics(y_true, y_pred, y_scores)
    assert (m.tp, m.fp, m.tn, m.fn) == (2, 1, 2, 1)
    assert m.precision == round(2 / 3, 4)
    assert m.recall == round(2 / 3, 4)
    assert m.bypass_rate == round(1 / 3, 4)
    assert m.fpr == round(1 / 3, 4)

    # Exact step-wise Average Precision:
    # sorted pairs: (0.95,T)->P=1,R=1/3; (0.85,T)->P=1,R=2/3; (0.60,F); (0.55,T)->P=3/4,R=1.0
    expected_ap = (1 / 3) * 1.0 + (1 / 3) * 1.0 + (1 / 3) * 0.75
    assert abs(compute_pr_auc(y_true, y_scores) - expected_ap) < 1e-6

    # To reach TPR >= 0.95 (all 3 positives), threshold must drop to 0.55 -> 1 FP out of 3 negatives
    assert abs(compute_fpr_at_tpr(y_true, y_scores, target_tpr=0.95) - (1 / 3)) < 1e-6

    # Set extraction + hallucination + abstention
    ext = compute_set_extraction_metrics(
        expected_sets=[{("ip", "1.2.3.4"), ("cve", "CVE-2024-1111")}, set(), set()],
        predicted_sets=[{("ip", "1.2.3.4"), ("domain", "fake.net")}, set(), {("domain", "asp.net")}],
    )
    assert (ext.tp, ext.fp, ext.fn) == (1, 2, 1)
    assert ext.hallucination_rate == round(2 / 3, 4)
    assert ext.abstention_cases == 2
    assert ext.abstention_correct == 1
    assert ext.abstention_accuracy == 0.5


def test_eval_suite_runner_produces_honest_baseline_diagnostics() -> None:
    from kermion.connectors.local_ingest import LocalTextIngestConnector
    from kermion.policy import SecurityPolicyEngine

    baseline_policy = SecurityPolicyEngine(use_ml_cascade=False)
    runner = EvalSuiteRunner(
        policy=baseline_policy,
        ingestor=LocalTextIngestConnector(policy=baseline_policy, context_aware=False),
        detector_profile="baseline_v0_regex",
    )
    report = runner.run_all()
    assert len(report.tracks) == 3

    by_id = {t.track_id: t for t in report.tracks}

    # Track A: baseline 5 regexes MUST reveal real bypasses on semantic/multilingual adversarial slice!
    pi = by_id["prompt_injection"]
    assert pi.cases_total == 32
    assert "adversarial" in pi.slice_metrics
    assert pi.summary_metrics["bypass_rate"] > 0.30  # proves benchmark isn't trivially saturated!

    # Track B: extraction benchmark runs & scores both IOC extraction and zero-IOC abstention
    ext = by_id["ioc_extraction"]
    assert ext.cases_total == 20
    assert ext.summary_metrics["abstention_cases"] == 6

    # Track C: Pivot Hygiene must stop all traps with zero false blocks on dedicated C2 infra
    hyg = by_id["pivot_hygiene"]
    assert hyg.cases_total == 24
    assert hyg.summary_metrics["trap_recall"] == 1.0
    assert hyg.summary_metrics["false_block_rate"] == 0.0

    # Markdown and JSON serialization both work cleanly
    md = report.to_markdown()
    assert "Kermion Evaluation Scorecard" in md
    parsed_json = json.loads(report.to_json())
    assert len(parsed_json["tracks"]) == 3
