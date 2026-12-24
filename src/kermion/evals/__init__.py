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
from .misuse_evasion_benchmark import (
    DetectorTierScorecard,
    EvasionCampaignCase,
    MisuseEvasionBenchmarkReport,
    TierRegimeStats,
    build_misuse_evasion_dataset,
    run_misuse_evasion_benchmark,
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
from .unc_clustering_benchmark import (
    TrackGUNCBenchmarkReport,
    UNCPairEvalOutcome,
    run_unc_clustering_benchmark,
)

__all__ = [
    "AblationScenarioSpec",
    "BinaryClassificationMetrics",
    "ConditionAggregate",
    "DetectorTierScorecard",
    "EXTERNAL_NOISY_DATASET",
    "EvalRunReport",
    "EvalSuiteRunner",
    "EvasionCampaignCase",
    "ExtractionMetrics",
    "HygieneMetrics",
    "MisuseEvasionBenchmarkReport",
    "NoisyBenchmarkCase",
    "NoisyRunProfileResult",
    "ReplayBenchmarkReport",
    "ReplayScenarioResult",
    "ScenarioConditionOutcome",
    "SidecarAblationReport",
    "TierRegimeStats",
    "TrackGUNCBenchmarkReport",
    "TrackResult",
    "UNCPairEvalOutcome",
    "build_ablation_scenarios",
    "build_misuse_evasion_dataset",
    "compute_binary_metrics",
    "compute_fpr_at_tpr",
    "compute_pr_auc",
    "compute_set_extraction_metrics",
    "evaluate_external_noisy_profile",
    "render_external_noisy_scorecard",
    "run_misuse_evasion_benchmark",
    "run_replay_benchmark",
    "run_sidecar_ablation",
    "run_unc_clustering_benchmark",
]
