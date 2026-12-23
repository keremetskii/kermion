"""Deterministic NATO 6x6 Admiralty Grading, Anti-Circular-Reporting & ICD 203 Calibration.

Key rigor invariants:
1. Source Reliability (A-F) is assigned deterministically from a versioned registry,
   never guessed freely by an LLM.
2. Information Credibility (1-6) collapses `root_origin_id` across receipts so 6 blogs
   citing 1 original post count as ONE independent origin (blocking echo-chamber laundering).
3. Calibrated Abstention returns `INSUFFICIENT_EVIDENCE` / `null` when evidence falls below threshold.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import AnalyticConfidence, EvidenceReceipt, ICD203Likelihood


# Default deterministic Source Reliability Registry (STANAG 2511 / AJP-2.1)
SOURCE_RELIABILITY_REGISTRY: dict[str, str] = {
    # A — Completely reliable (authoritative cryptographic/first-party/government registries)
    "icann_rdap": "A",
    "rdap": "A",
    "cisa_kev": "A",
    "ripestat": "A",
    "doh": "A",
    "crt_sh": "A",
    "nvd_api_2": "A",
    "first_party_telemetry": "A",
    "duckdb_sql_hunter": "A",
    # B — Usually reliable (established technical scanners & curated research indices)
    "shodan_internetdb": "B",
    "shodan_api": "B",
    "censys_v2": "B",
    "virustotal_passive": "B",
    "validin_pdns": "B",
    "sandbox_json_ingest": "B",
    "first_epss": "B",
    "urlscan": "B",
    "mitre_attack": "B",
    "malpedia": "B",
    "abusech_threatfox": "B",
    "abusech_malwarebazaar": "B",
    "abusech_urlhaus": "B",
    "spamhaus_drop": "B",
    # C — Fairly reliable (community/crowdsourced or multi-vendor OSINT)
    "ransomware_live": "C",
    "openphish": "C",
    "alienvault_otx": "C",
    "local_report_ingest": "C",
    # D — Not usually reliable (unvetted dark web/Telegram/paste channels)
    "telegram_underground": "D",
    "darkweb_forum": "D",
    "paste_scrape": "D",
    # E — Unreliable
    "known_disinfo_source": "E",
    # F — Reliability cannot be judged
    "unknown": "F",
}

RELIABILITY_RANK = {"A": 6, "B": 5, "C": 4, "D": 3, "E": 2, "F": 1}


@dataclass
class CorroborationAssessment:
    admiralty_grade: str               # e.g. "B2", "C3", "F6"
    source_reliability: str            # A..F
    info_credibility: int              # 1..6
    total_receipts: int
    independent_root_origins: int      # collapsed circular-reporting count
    circular_echoes_collapsed: int
    analytic_confidence: AnalyticConfidence
    abstain_recommended: bool
    rationale: str


def lookup_source_reliability(source_name: str) -> str:
    return SOURCE_RELIABILITY_REGISTRY.get(source_name.strip().lower(), "F")


def grade_claim_from_receipts(
    receipts: list[EvidenceReceipt],
    has_contradiction: bool = False,
) -> CorroborationAssessment:
    """Deterministically grade a claim from its linked EvidenceReceipts."""
    if not receipts:
        return CorroborationAssessment(
            admiralty_grade="F6",
            source_reliability="F",
            info_credibility=6,
            total_receipts=0,
            independent_root_origins=0,
            circular_echoes_collapsed=0,
            analytic_confidence=AnalyticConfidence.ABSTAINED,
            abstain_recommended=True,
            rationale="No verified EvidenceReceipts attached ('No Receipt, No Claim' -> abstain).",
        )

    # Collapse circular reporting via canonical root_origin_id
    roots: dict[str, list[EvidenceReceipt]] = {}
    for r in receipts:
        roots.setdefault(r.root_origin_id, []).append(r)

    unique_roots = len(roots)
    echoes = len(receipts) - unique_roots

    # Best reliability among independent root origins
    best_rel = max(
        (r.source_reliability for r in receipts),
        key=lambda rel: RELIABILITY_RANK.get(rel, 1),
    )

    # Credibility 1..6 determined strictly by independent root count + reliability + contradiction
    if has_contradiction:
        cred = 4  # Doubtful when contradicted by another verified receipt
    elif unique_roots >= 3 and best_rel in ("A", "B"):
        cred = 1  # Confirmed by 3+ genuinely independent origins
    elif unique_roots >= 2 and best_rel in ("A", "B", "C"):
        cred = 2  # Probably true (corroborated across >=2 independent origins)
    elif unique_roots == 1 and best_rel == "A":
        cred = 2  # Single authoritative registry/telemetry source (e.g., ICANN RDAP / CISA KEV)
    elif unique_roots == 1 and best_rel in ("B", "C"):
        cred = 3  # Possibly true — single non-authoritative origin (even if echoed by 10 blogs!)
    elif best_rel == "D":
        cred = 4  # Doubtful
    elif best_rel == "E":
        cred = 5  # Improbable
    else:
        cred = 6  # Truth cannot be judged

    grade = f"{best_rel}{cred}"

    # Calibrated Analytic Confidence + Abstention check
    if cred >= 6 or (best_rel in ("E", "F") and unique_roots < 2):
        confidence = AnalyticConfidence.ABSTAINED
        abstain = True
    elif cred == 1 and best_rel in ("A", "B"):
        confidence = AnalyticConfidence.HIGH
        abstain = False
    elif cred == 2 and best_rel in ("A", "B"):
        confidence = AnalyticConfidence.MODERATE
        abstain = False
    else:
        confidence = AnalyticConfidence.LOW
        abstain = False

    rationale = (
        f"Graded {grade} from {len(receipts)} receipt(s) collapsing to "
        f"{unique_roots} independent root origin(s)"
        + (f" ({echoes} circular echo(es) collapsed)" if echoes else "")
        + (" with active contradiction." if has_contradiction else ".")
    )
    return CorroborationAssessment(
        admiralty_grade=grade,
        source_reliability=best_rel,
        info_credibility=cred,
        total_receipts=len(receipts),
        independent_root_origins=unique_roots,
        circular_echoes_collapsed=echoes,
        analytic_confidence=confidence,
        abstain_recommended=abstain,
        rationale=rationale,
    )


def map_probability_to_icd203(
    probability: float | None,
    abstain: bool = False,
) -> ICD203Likelihood:
    """Enforce ODNI ICD 203 Words of Estimative Probability (WEP)."""
    if abstain or probability is None:
        return ICD203Likelihood.INSUFFICIENT_EVIDENCE
    p = max(0.0, min(1.0, probability))
    if p < 0.05:
        return ICD203Likelihood.REMOTE
    if p < 0.20:
        return ICD203Likelihood.VERY_UNLIKELY
    if p < 0.45:
        return ICD203Likelihood.UNLIKELY
    if p <= 0.55:
        return ICD203Likelihood.EVEN_CHANCE
    if p < 0.80:
        return ICD203Likelihood.LIKELY
    if p < 0.95:
        return ICD203Likelihood.VERY_LIKELY
    return ICD203Likelihood.ALMOST_CERTAIN
