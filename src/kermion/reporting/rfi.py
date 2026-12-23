"""Autonomous RFI (Request for Information) Answering Engine (CF-032).

Answers stakeholder questions (CISO, SOC, GRC, VulnMgmt) strictly from verified Dual-Graph
evidence receipts + Organization Digital Twin, returning calibrated ICD 203 judgments and
explicit Intelligence Gaps — or cleanly abstaining (`INSUFFICIENT_EVIDENCE`) with a
recommended collection playbook when the graph has no corroborating receipts!
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re

from ..admiralty import grade_claim_from_receipts
from ..models import AnalyticConfidence, ICD203Likelihood
from ..org_context import OrgContextProfile, correlate_investigation_to_org
from ..storage import DualGraphStore


STOPWORDS = {"does", "this", "that", "with", "from", "have", "about", "what", "which", "affect", "right", "there", "their", "been"}


@dataclass
class RFIAnswer:
    question: str
    abstained: bool
    likelihood: ICD203Likelihood
    confidence: AnalyticConfidence
    admiralty_grade: str
    bluf_answer: str
    supporting_entities: list[str] = field(default_factory=list)
    supporting_receipt_ids: list[str] = field(default_factory=list)
    org_exposure_verdict: str | None = None
    intelligence_gaps: list[str] = field(default_factory=list)
    recommended_collection_playbook: str | None = None


def answer_rfi(
    store: DualGraphStore,
    question: str,
    org_profile: OrgContextProfile | None = None,
) -> RFIAnswer:
    """Query the verified Dual-Graph to answer an RFI with zero hallucination and strict abstention."""
    tokens = [
        t.lower()
        for t in re.findall(r"[A-Za-z0-9._:-]{3,}", question)
        if t.lower() not in STOPWORDS
    ]

    matched_inv_ids: set[str] = set()
    matched_entities: list[str] = []

    ent_rows = store.conn.execute(
        "SELECT id, entity_type, canonical_value, hygiene_status FROM entities WHERE hygiene_status != 'block'"
    ).fetchall()
    for row in ent_rows:
        val = str(row["canonical_value"]).lower()
        if any(tok in val for tok in tokens):
            matched_entities.append(f"{row['entity_type']}:{row['canonical_value']}")
            inv_rows = store.conn.execute(
                "SELECT DISTINCT investigation_id FROM investigation_anchors WHERE entity_id = ?",
                (row["id"],),
            ).fetchall()
            for ir in inv_rows:
                matched_inv_ids.add(str(ir["investigation_id"]))

    # Also match investigation titles & objectives
    inv_all = store.conn.execute("SELECT id, title, objective FROM investigations").fetchall()
    for ir in inv_all:
        blob = f"{ir['title']} {ir['objective']}".lower()
        if sum(1 for tok in tokens if tok in blob) >= 2:
            matched_inv_ids.add(str(ir["id"]))

    receipts = []
    for iid in sorted(matched_inv_ids):
        receipts.extend(store.get_investigation_receipts(iid))

    if not matched_entities and not receipts:
        return RFIAnswer(
            question=question,
            abstained=True,
            likelihood=ICD203Likelihood.INSUFFICIENT_EVIDENCE,
            confidence=AnalyticConfidence.ABSTAINED,
            admiralty_grade="F6",
            bluf_answer=(
                "INSUFFICIENT_EVIDENCE: No verified entities or SHA-256 receipts in the Dual-Graph match this RFI. "
                "Abstaining rather than fabricating an assessment."
            ),
            intelligence_gaps=[f"No passive telemetry or ingested reporting covers terms: {', '.join(tokens[:6])}"],
            recommended_collection_playbook="incoming_report_triage",
        )

    assessment = grade_claim_from_receipts(receipts)
    org_verdict: str | None = None
    if org_profile and matched_inv_ids:
        best_score = -1
        for iid in matched_inv_ids:
            exp = correlate_investigation_to_org(store, iid, org_profile)
            if exp.relevance_score > best_score:
                best_score = exp.relevance_score
                org_verdict = f"{exp.relevance_verdict} (score {exp.relevance_score}/100)"

    bluf = (
        f"Dual-Graph telemetry matched {len(matched_entities)} verified observable(s) across "
        f"{len(matched_inv_ids)} investigation(s), backed by {len(receipts)} immutable SHA-256 receipt(s) "
        f"({assessment.independent_root_origins} independent root origin(s), Admiralty {assessment.admiralty_grade})."
    )
    if org_verdict:
        bluf += f" Organizational exposure assessment: {org_verdict}."

    gaps = []
    if assessment.independent_root_origins < 2:
        gaps.append("Single independent root origin only — corroborate via a second passive source before executive escalation.")

    return RFIAnswer(
        question=question,
        abstained=assessment.abstain_recommended,
        likelihood=ICD203Likelihood.LIKELY if assessment.independent_root_origins >= 2 else ICD203Likelihood.EVEN_CHANCE,
        confidence=assessment.analytic_confidence,
        admiralty_grade=assessment.admiralty_grade,
        bluf_answer=bluf,
        supporting_entities=sorted(set(matched_entities))[:20],
        supporting_receipt_ids=[r.id for r in receipts[:20]],
        org_exposure_verdict=org_verdict,
        intelligence_gaps=gaps,
    )
