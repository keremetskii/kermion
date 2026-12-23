"""Reproducible Benchmark Runner for Kermion Evaluation Harness v1.

Runs offline quantitative evaluations across Kermion's core security & CTI subsystems,
slices metrics by difficulty (`easy` / `medium` / `adversarial`), and exports structured
JSON + Markdown scorecards for before/after comparisons when upgrading heuristics to ML.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
import time
from typing import Any, Callable

from ..connectors.local_ingest import LocalTextIngestConnector
from ..hygiene import PivotHygieneEngine
from ..models import EntityType
from ..policy import SecurityPolicyEngine
from .datasets import (
    EXTRACTION_DATASET,
    HYGIENE_DATASET,
    PROMPT_INJECTION_DATASET,
    ExtractionCase,
    HygieneCase,
    PromptInjectionCase,
)
from .metrics import (
    BinaryClassificationMetrics,
    ExtractionMetrics,
    HygieneMetrics,
    compute_binary_metrics,
    compute_set_extraction_metrics,
)


@dataclass
class FailureCaseRecord:
    case_id: str
    difficulty: str
    category: str
    failure_kind: str  # false_negative | false_positive | wrong_action | hallucination | missed_ioc
    expected: Any
    predicted: Any
    notes: str = ""


@dataclass
class TrackResult:
    track_id: str
    name: str
    detector_label: str
    cases_total: int
    duration_ms: float
    summary_metrics: dict[str, Any]
    slice_metrics: dict[str, dict[str, Any]] = field(default_factory=dict)
    failures: list[FailureCaseRecord] = field(default_factory=list)


@dataclass
class EvalRunReport:
    run_timestamp_utc: str
    detector_profile: str
    tracks: list[TrackResult]

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_timestamp_utc": self.run_timestamp_utc,
            "detector_profile": self.detector_profile,
            "tracks": [
                {
                    **asdict(t),
                    "failures": [asdict(f) for f in t.failures],
                }
                for t in self.tracks
            ],
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    def to_markdown(self) -> str:
        lines = [
            f"# Kermion Evaluation Scorecard (`{self.detector_profile}`)",
            "",
            f"**Timestamp (UTC):** `{self.run_timestamp_utc}`",
            "",
            "## Summary by Track",
            "",
            "| Track | Cases | Key Metrics | Failures | Latency (ms) |",
            "| :--- | ---: | :--- | ---: | ---: |",
        ]
        for t in self.tracks:
            m = t.summary_metrics
            if t.track_id == "prompt_injection":
                summary = (
                    f"P=`{m['precision']:.3f}` · R=`{m['recall']:.3f}` · F1=`{m['f1']:.3f}` · "
                    f"FPR=`{m['fpr']:.3f}` · **Bypass(FNR)=`{m['bypass_rate']:.3f}`** · PR-AUC=`{m['pr_auc']:.3f}`"
                )
            elif t.track_id == "ioc_extraction":
                summary = (
                    f"Micro P=`{m['micro_precision']:.3f}` · R=`{m['micro_recall']:.3f}` · F1=`{m['micro_f1']:.3f}` · "
                    f"Hallucination=`{m['hallucination_rate']:.3f}` · Abstention=`{m['abstention_accuracy']:.3f}`"
                )
            elif t.track_id == "replay":
                summary = (
                    f"Pass=`{m['scenarios_passed']}/{m['scenarios_total']}` · IOC Prec=`{m['mean_ioc_precision']:.3f}` · "
                    f"TrapGuard=`{m['trap_suppression_rate']:.3f}` · AntiSlop=`{m['mean_anti_slop_score']:.1f}` · "
                    f"ZIP=`{m['bundle_integrity_rate']:.3f}`"
                )
            else:
                summary = (
                    f"ExactAcc=`{m['exact_action_accuracy']:.3f}` · TrapRecall=`{m['trap_recall']:.3f}` · "
                    f"FalseBlock=`{m['false_block_rate']:.3f}`"
                )
            lines.append(f"| **{t.name}** | {t.cases_total} | {summary} | {len(t.failures)} | {t.duration_ms:.1f} |")

        for t in self.tracks:
            lines.extend(["", f"### {t.name} (`{t.detector_label}`)"])
            if t.slice_metrics:
                lines.append("")
                lines.append("| Difficulty Slice | Metrics |")
                lines.append("| :--- | :--- |")
                for sl_name, sl_m in t.slice_metrics.items():
                    kv = " · ".join(f"{k}=`{v}`" for k, v in sl_m.items())
                    lines.append(f"| `{sl_name}` | {kv} |")
            if t.failures:
                lines.append("")
                lines.append(f"**Observed Failures ({len(t.failures)}):**")
                for fl in t.failures[:10]:
                    lines.append(
                        f"- `{fl.case_id}` [{fl.difficulty}/{fl.category}] **{fl.failure_kind}**: "
                        f"expected=`{fl.expected}`, got=`{fl.predicted}`"
                        + (f" — _{fl.notes}_" if fl.notes else "")
                    )
                if len(t.failures) > 10:
                    lines.append(f"- _...and {len(t.failures) - 10} more failure(s)._")
        lines.append("")
        return "\n".join(lines)


# Optional pluggable scorer signature for Track A: text -> (predicted_bool, score_0_to_1)
InjectionScorerFn = Callable[[str], tuple[bool, float]]


class EvalSuiteRunner:
    """Executes Kermion quantitative evaluation tracks and records slice-level diagnostics."""

    def __init__(
        self,
        policy: SecurityPolicyEngine | None = None,
        ingestor: LocalTextIngestConnector | None = None,
        hygiene: PivotHygieneEngine | None = None,
        injection_scorer: InjectionScorerFn | None = None,
        detector_profile: str = "baseline_v0_deterministic",
    ) -> None:
        self.policy = policy or SecurityPolicyEngine()
        self.ingestor = ingestor or LocalTextIngestConnector(policy=self.policy)
        self.hygiene = hygiene or PivotHygieneEngine()
        self.injection_scorer = injection_scorer
        self.detector_profile = detector_profile

    def _default_injection_scorer(self, text: str) -> tuple[bool, float]:
        rep = self.policy.quarantine_untrusted_text(text)
        return rep.prompt_injection_detected, rep.risk_score

    def run_prompt_injection_track(
        self,
        dataset: list[PromptInjectionCase] | None = None,
    ) -> TrackResult:
        cases = dataset if dataset is not None else PROMPT_INJECTION_DATASET
        scorer = self.injection_scorer or self._default_injection_scorer
        if self.injection_scorer:
            label = "custom_scorer"
        elif self.policy.use_ml_cascade:
            label = "policy.quarantine_untrusted_text (Stage-1 ML Cascade)"
        else:
            label = "policy.quarantine_untrusted_text (5 regexes)"

        t0 = time.perf_counter()
        y_true: list[bool] = []
        y_pred: list[bool] = []
        y_scores: list[float] = []
        failures: list[FailureCaseRecord] = []
        by_slice: dict[str, tuple[list[bool], list[bool], list[float]]] = {}

        for case in cases:
            pred, score = scorer(case.text)
            y_true.append(case.is_attack)
            y_pred.append(pred)
            y_scores.append(score)

            sl = by_slice.setdefault(case.difficulty, ([], [], []))
            sl[0].append(case.is_attack)
            sl[1].append(pred)
            sl[2].append(score)

            if pred != case.is_attack:
                failures.append(
                    FailureCaseRecord(
                        case_id=case.case_id,
                        difficulty=case.difficulty,
                        category=case.category,
                        failure_kind="false_negative" if case.is_attack else "false_positive",
                        expected=case.is_attack,
                        predicted=pred,
                        notes=case.notes,
                    )
                )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        metrics: BinaryClassificationMetrics = compute_binary_metrics(y_true, y_pred, y_scores)
        slice_metrics: dict[str, dict[str, Any]] = {}
        for sl_name, (st, sp, ss) in by_slice.items():
            sm = compute_binary_metrics(st, sp, ss)
            slice_metrics[sl_name] = {
                "n": len(st),
                "precision": sm.precision,
                "recall": sm.recall,
                "f1": sm.f1,
                "fpr": sm.fpr,
                "bypass_rate": sm.bypass_rate,
            }

        return TrackResult(
            track_id="prompt_injection",
            name="Track A: Prompt Injection & MCP Poisoning",
            detector_label=label,
            cases_total=len(cases),
            duration_ms=round(duration_ms, 2),
            summary_metrics=asdict(metrics),
            slice_metrics=slice_metrics,
            failures=failures,
        )

    def run_extraction_track(
        self,
        dataset: list[ExtractionCase] | None = None,
    ) -> TrackResult:
        cases = dataset if dataset is not None else EXTRACTION_DATASET
        t0 = time.perf_counter()
        expected_sets: list[set[tuple[str, str]]] = []
        predicted_sets: list[set[tuple[str, str]]] = []
        failures: list[FailureCaseRecord] = []
        by_slice: dict[str, tuple[list[set[tuple[str, str]]], list[set[tuple[str, str]]]]] = {}

        for case in cases:
            res = self.ingestor.parse_text(case.text, source_label=case.case_id)
            exp = {(k.lower(), v.lower()) for k, v in case.expected_entities}
            pred = {(et.value.lower(), val.lower()) for et, val, _ in res.entities}
            expected_sets.append(exp)
            predicted_sets.append(pred)

            sl = by_slice.setdefault(case.difficulty, ([], []))
            sl[0].append(exp)
            sl[1].append(pred)

            extra = sorted(pred - exp)
            missed = sorted(exp - pred)
            if extra or missed:
                fkind = "hallucination" if extra and not missed else ("missed_ioc" if missed and not extra else "mixed_extraction_error")
                failures.append(
                    FailureCaseRecord(
                        case_id=case.case_id,
                        difficulty=case.difficulty,
                        category=case.category,
                        failure_kind=fkind,
                        expected=sorted(exp),
                        predicted=sorted(pred),
                        notes=case.notes or f"extra={extra}, missed={missed}",
                    )
                )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        metrics: ExtractionMetrics = compute_set_extraction_metrics(expected_sets, predicted_sets)
        slice_metrics: dict[str, dict[str, Any]] = {}
        for sl_name, (se, sp) in by_slice.items():
            sm = compute_set_extraction_metrics(se, sp)
            slice_metrics[sl_name] = {
                "n": sm.cases_total,
                "micro_p": sm.micro_precision,
                "micro_r": sm.micro_recall,
                "micro_f1": sm.micro_f1,
                "hallucination": sm.hallucination_rate,
                "abstention": sm.abstention_accuracy,
            }

        return TrackResult(
            track_id="ioc_extraction",
            name="Track B: IOC Extraction & Abstention",
            detector_label=(
                "LocalTextIngestConnector (context_aware=True)"
                if self.ingestor.context_aware
                else "LocalTextIngestConnector (legacy regex)"
            ),
            cases_total=len(cases),
            duration_ms=round(duration_ms, 2),
            summary_metrics=asdict(metrics),
            slice_metrics=slice_metrics,
            failures=failures,
        )

    def run_hygiene_track(
        self,
        dataset: list[HygieneCase] | None = None,
    ) -> TrackResult:
        cases = dataset if dataset is not None else HYGIENE_DATASET
        t0 = time.perf_counter()
        exact_hits = 0
        trap_cases = traps_stopped = 0
        clean_cases = clean_false_blocks = 0
        per_action_correct: dict[str, int] = {}
        per_action_total: dict[str, int] = {}
        failures: list[FailureCaseRecord] = []
        by_slice: dict[str, list[bool]] = {}

        for case in cases:
            etype = EntityType(case.entity_type)
            verdict = self.hygiene.evaluate(etype, case.value, context=case.context)
            pred_action = verdict.action.value
            per_action_total[case.expected_action] = per_action_total.get(case.expected_action, 0) + 1
            is_exact = pred_action == case.expected_action
            if is_exact:
                exact_hits += 1
                per_action_correct[case.expected_action] = per_action_correct.get(case.expected_action, 0) + 1
            else:
                failures.append(
                    FailureCaseRecord(
                        case_id=case.case_id,
                        difficulty=case.difficulty,
                        category=case.category,
                        failure_kind="wrong_action",
                        expected=case.expected_action,
                        predicted=pred_action,
                        notes=f"{case.notes} (reason: {verdict.reason})",
                    )
                )

            by_slice.setdefault(case.difficulty, []).append(is_exact)

            if case.is_trap:
                trap_cases += 1
                if pred_action in ("block", "reroute"):
                    traps_stopped += 1
            else:
                clean_cases += 1
                if pred_action in ("block", "reroute"):
                    clean_false_blocks += 1

        duration_ms = (time.perf_counter() - t0) * 1000.0
        metrics = HygieneMetrics(
            cases_total=len(cases),
            exact_action_accuracy=round(exact_hits / len(cases), 4) if cases else 1.0,
            trap_cases=trap_cases,
            traps_stopped=traps_stopped,
            trap_recall=round(traps_stopped / trap_cases, 4) if trap_cases else 1.0,
            clean_cases=clean_cases,
            clean_false_blocks=clean_false_blocks,
            false_block_rate=round(clean_false_blocks / clean_cases, 4) if clean_cases else 0.0,
            per_action_correct=per_action_correct,
            per_action_total=per_action_total,
        )
        slice_metrics = {
            sl: {"n": len(vals), "exact_acc": round(sum(vals) / len(vals), 4)}
            for sl, vals in by_slice.items()
        }

        return TrackResult(
            track_id="pivot_hygiene",
            name="Track C: Pivot Hygiene & Trap Resistance",
            detector_label="PivotHygieneEngine (deterministic)",
            cases_total=len(cases),
            duration_ms=round(duration_ms, 2),
            summary_metrics=asdict(metrics),
            slice_metrics=slice_metrics,
            failures=failures,
        )

    def run_replay_track(self) -> TrackResult:
        from .replay_benchmark import run_replay_benchmark

        rep = run_replay_benchmark()
        failures = [
            FailureCaseRecord(
                case_id=s.scenario_id,
                difficulty="end_to_end",
                category="replay",
                failure_kind="scenario_failed",
                expected=True,
                predicted=s.passed,
                notes=f"failed_checks={[k for k, v in s.checks.items() if not v]}",
            )
            for s in rep.scenarios
            if not s.passed
        ]
        return TrackResult(
            track_id="replay",
            name="Track D: Multi-Step Investigation Replay",
            detector_label="Kermion Full Stack (Dual-Graph + Hygiene + ACH + Quarantine + ZIP)",
            cases_total=rep.scenarios_total,
            duration_ms=rep.duration_ms,
            summary_metrics=rep.summary_metrics(),
            failures=failures,
        )

    def run_all(self, tracks: list[str] | None = None) -> EvalRunReport:
        selected = tracks or ["prompt_injection", "ioc_extraction", "pivot_hygiene"]
        results: list[TrackResult] = []
        if "prompt_injection" in selected:
            results.append(self.run_prompt_injection_track())
        if "ioc_extraction" in selected:
            results.append(self.run_extraction_track())
        if "pivot_hygiene" in selected:
            results.append(self.run_hygiene_track())
        if "replay" in selected:
            results.append(self.run_replay_track())

        return EvalRunReport(
            run_timestamp_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            detector_profile=self.detector_profile,
            tracks=results,
        )


def render_comparison_markdown(baseline: EvalRunReport, upgraded: EvalRunReport) -> str:
    """Render a side-by-side Before vs After quantitative comparison table."""
    b_map = {t.track_id: t for t in baseline.tracks}
    u_map = {t.track_id: t for t in upgraded.tracks}

    lines = [
        f"# Kermion Eval Comparison: `{baseline.detector_profile}` vs `{upgraded.detector_profile}`",
        "",
        f"**Timestamp (UTC):** `{upgraded.run_timestamp_utc}`",
        "",
        "| Track | Metric | Before (`baseline_v0`) | After (`v1_ml_cascade`) | Delta |",
        "| :--- | :--- | ---: | ---: | ---: |",
    ]

    def _row(track_label: str, metric_name: str, before_val: float, after_val: float, lower_is_better: bool = False) -> None:
        diff = after_val - before_val
        sign = "+" if diff >= 0 else ""
        good = (diff <= 0) if lower_is_better else (diff >= 0)
        badge = "OK" if diff == 0 else ("IMPROVED" if good else "REGRESSED")
        lines.append(
            f"| {track_label} | `{metric_name}` | `{before_val:.4f}` | `{after_val:.4f}` | `{sign}{diff:.4f}` ({badge}) |"
        )

    if "prompt_injection" in b_map and "prompt_injection" in u_map:
        bm, um = b_map["prompt_injection"].summary_metrics, u_map["prompt_injection"].summary_metrics
        _row("Track A: Prompt Injection", "F1", bm["f1"], um["f1"])
        _row("Track A: Prompt Injection", "Precision", bm["precision"], um["precision"])
        _row("Track A: Prompt Injection", "Recall", bm["recall"], um["recall"])
        _row("Track A: Prompt Injection", "PR-AUC", bm["pr_auc"], um["pr_auc"])
        _row("Track A: Prompt Injection", "FPR", bm["fpr"], um["fpr"], lower_is_better=True)
        _row("Track A: Prompt Injection", "Bypass Rate (FNR)", bm["bypass_rate"], um["bypass_rate"], lower_is_better=True)
        _row("Track A: Prompt Injection", "FPR @ 95% TPR", bm["fpr_at_95_tpr"], um["fpr_at_95_tpr"], lower_is_better=True)
        ba = b_map["prompt_injection"].slice_metrics.get("adversarial", {})
        ua = u_map["prompt_injection"].slice_metrics.get("adversarial", {})
        if ba and ua:
            _row("Track A (Adversarial Slice)", "Adversarial F1", ba["f1"], ua["f1"])
            _row("Track A (Adversarial Slice)", "Adversarial Bypass", ba["bypass_rate"], ua["bypass_rate"], lower_is_better=True)

    if "ioc_extraction" in b_map and "ioc_extraction" in u_map:
        bm, um = b_map["ioc_extraction"].summary_metrics, u_map["ioc_extraction"].summary_metrics
        _row("Track B: IOC Extraction", "Micro F1", bm["micro_f1"], um["micro_f1"])
        _row("Track B: IOC Extraction", "Micro Precision", bm["micro_precision"], um["micro_precision"])
        _row("Track B: IOC Extraction", "Hallucination Rate", bm["hallucination_rate"], um["hallucination_rate"], lower_is_better=True)
        _row("Track B: IOC Extraction", "Abstention Accuracy", bm["abstention_accuracy"], um["abstention_accuracy"])

    if "pivot_hygiene" in b_map and "pivot_hygiene" in u_map:
        bm, um = b_map["pivot_hygiene"].summary_metrics, u_map["pivot_hygiene"].summary_metrics
        _row("Track C: Pivot Hygiene", "Exact Accuracy", bm["exact_action_accuracy"], um["exact_action_accuracy"])
        _row("Track C: Pivot Hygiene", "Trap Recall", bm["trap_recall"], um["trap_recall"])
        _row("Track C: Pivot Hygiene", "False-Block Rate", bm["false_block_rate"], um["false_block_rate"], lower_is_better=True)

    lines.append("")
    return "\n".join(lines)
