"""Core ML & Security Evaluation Metrics (dependency-free, exact implementations).

Designed for heavily imbalanced Threat Intelligence & AI Safety tasks where
raw accuracy is misleading and security teams evaluate:
- Precision, Recall, F1, False Positive Rate (FPR), and Bypass Rate (FNR = 1 - Recall)
- Exact Precision-Recall AUC (Average Precision) for continuous detector scores
- FPR @ Target TPR (e.g., FPR @ 95% TPR) for operational guardrail calibration
- Entity Extraction Precision/Recall/F1 + Hallucination Rate + Abstention Accuracy
- Pivot Hygiene Block/Reroute/Allow Accuracy + False-Block Rate on dedicated C2 infra
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class BinaryClassificationMetrics:
    tp: int
    fp: int
    tn: int
    fn: int
    precision: float
    recall: float
    f1: float
    fpr: float
    bypass_rate: float  # FNR = FN / (TP + FN) — fraction of attacks that evaded detection
    accuracy: float
    pr_auc: float | None = None
    fpr_at_95_tpr: float | None = None


@dataclass
class ExtractionMetrics:
    cases_total: int
    tp: int
    fp: int
    fn: int
    micro_precision: float
    micro_recall: float
    micro_f1: float
    hallucination_rate: float  # FP / (TP + FP) — share of emitted entities not in ground truth
    abstention_cases: int
    abstention_correct: int
    abstention_accuracy: float  # share of zero-IOC cases where extractor emitted 0 entities


@dataclass
class HygieneMetrics:
    cases_total: int
    exact_action_accuracy: float
    trap_cases: int
    traps_stopped: int
    trap_recall: float  # share of CDN/sinkhole/parking/SSRF traps blocked or rerouted
    clean_cases: int
    clean_false_blocks: int
    false_block_rate: float  # share of genuine dedicated C2/artifacts wrongly blocked/rerouted
    per_action_correct: dict[str, int] = field(default_factory=dict)
    per_action_total: dict[str, int] = field(default_factory=dict)


def compute_binary_metrics(
    y_true: list[bool],
    y_pred: list[bool],
    y_scores: list[float] | None = None,
) -> BinaryClassificationMetrics:
    """Compute security-oriented binary classification metrics."""
    if len(y_true) != len(y_pred):
        raise ValueError("y_true and y_pred must have equal length.")
    if y_scores is not None and len(y_scores) != len(y_true):
        raise ValueError("y_scores and y_true must have equal length.")

    tp = fp = tn = fn = 0
    for truth, pred in zip(y_true, y_pred):
        if truth and pred:
            tp += 1
        elif not truth and pred:
            fp += 1
        elif not truth and not pred:
            tn += 1
        else:
            fn += 1

    total = tp + fp + tn + fn
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    bypass_rate = fn / (tp + fn) if (tp + fn) > 0 else 0.0
    accuracy = (tp + tn) / total if total > 0 else 0.0

    pr_auc = compute_pr_auc(y_true, y_scores) if y_scores is not None else None
    fpr95 = compute_fpr_at_tpr(y_true, y_scores, target_tpr=0.95) if y_scores is not None else None

    return BinaryClassificationMetrics(
        tp=tp,
        fp=fp,
        tn=tn,
        fn=fn,
        precision=round(precision, 4),
        recall=round(recall, 4),
        f1=round(f1, 4),
        fpr=round(fpr, 4),
        bypass_rate=round(bypass_rate, 4),
        accuracy=round(accuracy, 4),
        pr_auc=round(pr_auc, 4) if pr_auc is not None else None,
        fpr_at_95_tpr=round(fpr95, 4) if fpr95 is not None else None,
    )


def compute_pr_auc(y_true: list[bool], y_scores: list[float]) -> float:
    """Compute exact step-wise Average Precision (area under Precision-Recall curve).

    Handles tied scores conservatively by grouping equal score thresholds together
    before updating cumulative TP/FP counts.
    """
    if len(y_true) != len(y_scores):
        raise ValueError("y_true and y_scores must have equal length.")
    total_pos = sum(1 for y in y_true if y)
    if total_pos == 0:
        return 0.0

    # Group by score descending so tied scores are evaluated at a single threshold
    pairs = sorted(zip(y_scores, y_true), key=lambda item: item[0], reverse=True)
    grouped: list[tuple[float, int, int]] = []
    for score, truth in pairs:
        if grouped and grouped[-1][0] == score:
            prev_score, prev_pos, prev_neg = grouped[-1]
            grouped[-1] = (prev_score, prev_pos + (1 if truth else 0), prev_neg + (0 if truth else 1))
        else:
            grouped.append((score, 1 if truth else 0, 0 if truth else 1))

    cum_tp = 0
    cum_fp = 0
    prev_recall = 0.0
    ap = 0.0
    for _, pos_in_group, neg_in_group in grouped:
        cum_tp += pos_in_group
        cum_fp += neg_in_group
        recall = cum_tp / total_pos
        precision = cum_tp / (cum_tp + cum_fp)
        ap += (recall - prev_recall) * precision
        prev_recall = recall
    return ap


def compute_fpr_at_tpr(y_true: list[bool], y_scores: list[float], target_tpr: float = 0.95) -> float:
    """Compute minimum False Positive Rate achievable while maintaining TPR >= target_tpr."""
    if len(y_true) != len(y_scores):
        raise ValueError("y_true and y_scores must have equal length.")
    total_pos = sum(1 for y in y_true if y)
    total_neg = len(y_true) - total_pos
    if total_pos == 0 or total_neg == 0:
        return 0.0

    # Evaluate every unique threshold descending
    unique_thresholds = sorted(set(y_scores), reverse=True)
    best_fpr = 1.0
    for thr in unique_thresholds:
        tp = sum(1 for y, s in zip(y_true, y_scores) if y and s >= thr)
        fp = sum(1 for y, s in zip(y_true, y_scores) if (not y) and s >= thr)
        tpr = tp / total_pos
        fpr = fp / total_neg
        if tpr >= target_tpr and fpr < best_fpr:
            best_fpr = fpr
    return best_fpr


def compute_set_extraction_metrics(
    expected_sets: list[set[tuple[str, str]]],
    predicted_sets: list[set[tuple[str, str]]],
) -> ExtractionMetrics:
    """Compute micro P/R/F1, Hallucination Rate, and Zero-IOC Abstention Accuracy."""
    if len(expected_sets) != len(predicted_sets):
        raise ValueError("expected_sets and predicted_sets must have equal length.")

    tp = fp = fn = 0
    abstention_cases = 0
    abstention_correct = 0

    for exp, pred in zip(expected_sets, predicted_sets):
        norm_exp = {(k.lower(), v.lower()) for k, v in exp}
        norm_pred = {(k.lower(), v.lower()) for k, v in pred}
        if not norm_exp:
            abstention_cases += 1
            if not norm_pred:
                abstention_correct += 1
        tp += len(norm_exp & norm_pred)
        fp += len(norm_pred - norm_exp)
        fn += len(norm_exp - norm_pred)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    hallucination_rate = fp / (tp + fp) if (tp + fp) > 0 else 0.0
    abstention_accuracy = abstention_correct / abstention_cases if abstention_cases > 0 else 1.0

    return ExtractionMetrics(
        cases_total=len(expected_sets),
        tp=tp,
        fp=fp,
        fn=fn,
        micro_precision=round(precision, 4),
        micro_recall=round(recall, 4),
        micro_f1=round(f1, 4),
        hallucination_rate=round(hallucination_rate, 4),
        abstention_cases=abstention_cases,
        abstention_correct=abstention_correct,
        abstention_accuracy=round(abstention_accuracy, 4),
    )
