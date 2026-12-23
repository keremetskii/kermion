"""Programmatic Analysis of Competing Hypotheses (ACH) + Linchpin Sensitivity Engine.

Implements Richards Heuer's falsification methodology in deterministic code:
- Lower inconsistency score = stronger surviving hypothesis (falsification > confirmation).
- Automatically computes **Diagnosticity** for every evidence item (evidence that scores
  identically across all hypotheses has 0 diagnosticity and cannot inflate confidence!).
- Supports **ABSENT_I ("Dogs That Didn't Bark")** for expected-but-missing evidence.
- Runs an automated **Leave-One-Out Sensitivity Flip-Test** to expose single-point-of-failure
  linchpin evidence items.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import ACHRating


# Heuer-style inconsistency penalties (positive penalty = evidence disconfirms hypothesis)
INCONSISTENCY_PENALTY: dict[ACHRating, float] = {
    ACHRating.CC: 0.0,        # Strongly consistent -> 0 penalty
    ACHRating.C: 0.0,         # Consistent -> 0 penalty
    ACHRating.N: 0.0,         # Neutral / N/A -> 0 penalty
    ACHRating.I: 1.0,         # Inconsistent -> -1 penalty
    ACHRating.II: 2.0,        # Strongly inconsistent -> -2 penalty
    ACHRating.ABSENT_I: 1.25, # Expected evidence absent ("dog that didn't bark")
}

# Numeric valence used strictly to compute Diagnosticity spread across hypotheses
RATING_VALENCE: dict[ACHRating, float] = {
    ACHRating.CC: 2.0,
    ACHRating.C: 1.0,
    ACHRating.N: 0.0,
    ACHRating.I: -1.0,
    ACHRating.ABSENT_I: -1.25,
    ACHRating.II: -2.0,
}

# Admiralty weight multiplier so A1/B2 evidence carries more weight than D4 rumors
ADMIRALTY_WEIGHT: dict[str, float] = {
    "A": 1.0,
    "B": 0.9,
    "C": 0.75,
    "D": 0.45,
    "E": 0.25,
    "F": 0.35,
}


@dataclass
class ACHHypothesis:
    code: str                   # e.g. H1, H2, H3
    statement: str
    is_devils_advocate: bool = False


@dataclass
class ACHEvidenceItem:
    evidence_id: str
    label: str
    admiralty_grade: str        # e.g. "B2", "C3"
    ratings: dict[str, ACHRating]  # hypothesis_code -> ACHRating
    receipt_id: str | None = None
    rationale: str = ""


@dataclass
class LinchpinFinding:
    evidence_id: str
    label: str
    original_winner: str
    flipped_winner: str
    explanation: str


@dataclass
class ACHEvaluation:
    ranked_hypotheses: list[tuple[ACHHypothesis, float]]  # sorted ascending by inconsistency penalty
    leading_hypothesis: ACHHypothesis | None
    diagnosticity_by_evidence: dict[str, float]           # 0.0 (useless/generic) .. 1.0 (highly diagnostic)
    low_diagnosticity_noise: list[str]
    linchpins: list[LinchpinFinding] = field(default_factory=list)
    margin_to_runner_up: float = 0.0

    @property
    def runner_up_hypothesis(self) -> ACHHypothesis | None:
        return self.ranked_hypotheses[1][0] if len(self.ranked_hypotheses) >= 2 else None

    @property
    def is_tie(self) -> bool:
        """True when top two competing hypotheses are effectively tied (margin < 0.25)."""
        return len(self.ranked_hypotheses) >= 2 and self.margin_to_runner_up < 0.25

    @property
    def confidence_cap(self) -> str:
        """ICD 203 confidence ceiling for attribution claims based on ACH separation margin.

        Prevents claiming 'High Confidence' when a competing Devil's Advocate hypothesis
        has not been falsified (e.g., tie 0.0 vs 0.0 on multi-tenant ORB conflation).
        """
        if len(self.ranked_hypotheses) < 2:
            return "Moderate"
        if self.is_tie:
            return "Low"
        if self.margin_to_runner_up < 1.0 or self.linchpins:
            return "Moderate"
        return "High"


class ACHEngine:
    """Deterministic ACH matrix evaluator with diagnosticity & flip-test sensitivity."""

    def _admiralty_multiplier(self, grade: str) -> float:
        if not grade:
            return 0.35
        rel_w = ADMIRALTY_WEIGHT.get(grade[0].upper(), 0.35)
        cred_num = int(grade[1]) if len(grade) > 1 and grade[1].isdigit() else 6
        cred_w = max(0.2, 1.0 - (cred_num - 1) * 0.14)
        return round(rel_w * cred_w, 3)

    def _compute_diagnosticity(
        self,
        item: ACHEvidenceItem,
        hyp_codes: list[str],
    ) -> float:
        """Evidence that supports/fits every hypothesis equally has 0.0 diagnosticity."""
        if len(hyp_codes) < 2:
            return 0.0
        valences = [RATING_VALENCE[item.ratings.get(code, ACHRating.N)] for code in hyp_codes]
        spread = max(valences) - min(valences)  # range 0.0 .. 4.0
        return round(min(1.0, spread / 4.0), 3)

    def _score_hypotheses(
        self,
        hypotheses: list[ACHHypothesis],
        evidence_items: list[ACHEvidenceItem],
    ) -> list[tuple[ACHHypothesis, float]]:
        hyp_codes = [h.code for h in hypotheses]
        totals: dict[str, float] = {h.code: 0.0 for h in hypotheses}

        for item in evidence_items:
            diag = self._compute_diagnosticity(item, hyp_codes)
            if diag == 0.0:
                continue  # Zero-diagnosticity generic artifact cannot influence scores
            weight = self._admiralty_multiplier(item.admiralty_grade) * (0.5 + 0.5 * diag)
            for h in hypotheses:
                rating = item.ratings.get(h.code, ACHRating.N)
                totals[h.code] += INCONSISTENCY_PENALTY[rating] * weight

        ranked = sorted(
            [(h, round(totals[h.code], 3)) for h in hypotheses],
            key=lambda pair: (pair[1], pair[0].code),
        )
        return ranked

    def evaluate(
        self,
        hypotheses: list[ACHHypothesis],
        evidence_items: list[ACHEvidenceItem],
    ) -> ACHEvaluation:
        if not hypotheses:
            return ACHEvaluation(
                ranked_hypotheses=[],
                leading_hypothesis=None,
                diagnosticity_by_evidence={},
                low_diagnosticity_noise=[],
            )

        hyp_codes = [h.code for h in hypotheses]
        diag_map: dict[str, float] = {}
        low_diag: list[str] = []
        for item in evidence_items:
            d = self._compute_diagnosticity(item, hyp_codes)
            diag_map[item.evidence_id] = d
            if d < 0.25:
                low_diag.append(item.label)

        ranked = self._score_hypotheses(hypotheses, evidence_items)
        winner = ranked[0][0]
        margin = round(ranked[1][1] - ranked[0][1], 3) if len(ranked) > 1 else 0.0

        # Leave-one-out Sensitivity ("Linchpin") Flip-Test
        linchpins: list[LinchpinFinding] = []
        if len(evidence_items) >= 2 and len(hypotheses) >= 2:
            for idx, dropped in enumerate(evidence_items):
                subset = evidence_items[:idx] + evidence_items[idx + 1 :]
                sub_ranked = self._score_hypotheses(hypotheses, subset)
                sub_winner = sub_ranked[0][0]
                if sub_winner.code != winner.code:
                    linchpins.append(
                        LinchpinFinding(
                            evidence_id=dropped.evidence_id,
                            label=dropped.label,
                            original_winner=winner.code,
                            flipped_winner=sub_winner.code,
                            explanation=(
                                f"Removing '{dropped.label}' ({dropped.admiralty_grade}) flips leading "
                                f"hypothesis from {winner.code} to {sub_winner.code}."
                            ),
                        )
                    )

        return ACHEvaluation(
            ranked_hypotheses=ranked,
            leading_hypothesis=winner,
            diagnosticity_by_evidence=diag_map,
            low_diagnosticity_noise=low_diag,
            linchpins=linchpins,
            margin_to_runner_up=margin,
        )
