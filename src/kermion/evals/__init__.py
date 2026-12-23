"""Kermion Quantitative Evaluation Harness (metrics, adversarial datasets, benchmark runner)."""

from .metrics import (
    BinaryClassificationMetrics,
    ExtractionMetrics,
    HygieneMetrics,
    compute_binary_metrics,
    compute_fpr_at_tpr,
    compute_pr_auc,
    compute_set_extraction_metrics,
)
from .runner import EvalRunReport, EvalSuiteRunner, TrackResult

__all__ = [
    "BinaryClassificationMetrics",
    "EvalRunReport",
    "EvalSuiteRunner",
    "ExtractionMetrics",
    "HygieneMetrics",
    "TrackResult",
    "compute_binary_metrics",
    "compute_fpr_at_tpr",
    "compute_pr_auc",
    "compute_set_extraction_metrics",
]
