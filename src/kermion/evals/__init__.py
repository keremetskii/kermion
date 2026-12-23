"""Kermion Quantitative Evaluation Harness (metrics, adversarial datasets, benchmark runner)."""

from .external_noisy_benchmark import (
    EXTERNAL_NOISY_DATASET,
    NoisyBenchmarkCase,
    NoisyRunProfileResult,
    evaluate_external_noisy_profile,
    render_external_noisy_scorecard,
)
from .metrics import (
    BinaryClassificationMetrics,
    ExtractionMetrics,
    HygieneMetrics,
    compute_binary_metrics,
    compute_fpr_at_tpr,
    compute_pr_auc,
    compute_set_extraction_metrics,
)
from .replay_benchmark import (
    ReplayBenchmarkReport,
    ReplayScenarioResult,
    run_replay_benchmark,
)
from .runner import EvalRunReport, EvalSuiteRunner, TrackResult
from .sidecar_ablation import (
    AblationScenarioSpec,
    ConditionAggregate,
    ScenarioConditionOutcome,
    SidecarAblationReport,
    build_ablation_scenarios,
    run_sidecar_ablation,
)

__all__ = [
    "AblationScenarioSpec",
    "BinaryClassificationMetrics",
    "ConditionAggregate",
    "EXTERNAL_NOISY_DATASET",
    "EvalRunReport",
    "EvalSuiteRunner",
    "ExtractionMetrics",
    "HygieneMetrics",
    "NoisyBenchmarkCase",
    "NoisyRunProfileResult",
    "ReplayBenchmarkReport",
    "ReplayScenarioResult",
    "ScenarioConditionOutcome",
    "SidecarAblationReport",
    "TrackResult",
    "build_ablation_scenarios",
    "compute_binary_metrics",
    "compute_fpr_at_tpr",
    "compute_pr_auc",
    "compute_set_extraction_metrics",
    "evaluate_external_noisy_profile",
    "render_external_noisy_scorecard",
    "run_replay_benchmark",
    "run_sidecar_ablation",
]
