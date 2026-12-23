"""Active Hypothesis-Driven ACH Orchestrator & Information-Gain Gap Engine.

Closes the analytical reasoning loop so both Kermion's internal `AutonomousLLMPlanner`
and external host frontier agents (Claude Code / Gemini CLI via MCP) investigate strictly
by **hypothesis falsification** rather than blind indicator expansion:

  1. Compiles verified `[F#]` facts, entity dispositions, hygiene traps, and root origins.
  2. Synthesizes 3 mutually exclusive competing hypotheses (including Devil's Advocate).
  3. Deterministically evaluates Admiralty-weighted ACH penalties, diagnosticity, ties,
     and Leave-One-Out Linchpin fragility.
  4. Computes concrete `InformationGainGap`s ("what exact missing evidence breaks this tie
     or validates this hunting lead?") mapped to actionable passive connectors.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from .ach import ACHEngine, ACHEvaluation, ACHEvidenceItem, ACHHypothesis
from .hygiene import is_commercial_vps_asn
from .models import ACHRating, EntityRecord, EntityType, ExplorationNodeType, HygieneAction
from .reporting.generator import compile_factsheet_from_store
from .storage import DualGraphStore


_HIGH_SIGNAL_POSITIVE_RE = re.compile(
    r"(?:malicious=[1-9]\d*|pulse|cisa\s+kev\s+hit|actively\s+exploited|malwarebazaar\s+hit|"
    r"threatfox\s+matched\s+[1-9]|c2|beacon|ransomware|stealer|cobalt\s+strike|sliver|"
    r"phishing|credential\s+harvest|backdoor|rat\b)",
    re.I,
)
_EMPTY_ZERO_HIT_RE = re.compile(
    r"(?:returned\s+0\b|matched\s+0\b|0\s+pulse|malicious=0,\s*suspicious=0|"
    r"not\s+currently\s+listed|has\s+no\s+(?:passive|indexed)\s+record)",
    re.I,
)

# Preferred passive connectors by entity type for disambiguating ACH ties (matched to exact `.name` strings!)
PREFERRED_CONNECTORS_BY_TYPE: dict[EntityType, list[str]] = {
    EntityType.IP: ["virustotal_passive", "alienvault_otx", "shodan_api", "shodan_internetdb", "abusech_threatfox", "rdap", "ripestat"],
    EntityType.DOMAIN: ["virustotal_passive", "alienvault_otx", "crt_sh", "doh", "rdap", "urlscan", "abusech_threatfox"],
    EntityType.SHA256: ["virustotal_passive", "alienvault_otx", "abusech_malwarebazaar", "abusech_threatfox"],
    EntityType.CVE: ["cisa_kev", "first_epss", "nvd_api_2"],
    EntityType.ASN: ["ripestat", "rdap"],
}


@dataclass
class InformationGainGap:
    gap_id: str
    priority: int  # 1 (highest) .. 100
    kind: str      # ach_tie_breaker | hunting_lead_corroboration | linchpin_corroboration | single_origin_blindspot | cdn_origin_unwrap
    question: str
    target_entity: str | None = None
    target_entity_type: str | None = None
    recommended_connectors: list[str] = field(default_factory=list)
    why_it_matters: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "gap_id": self.gap_id,
            "priority": self.priority,
            "kind": self.kind,
            "question": self.question,
            "target_entity": self.target_entity,
            "target_entity_type": self.target_entity_type,
            "recommended_connectors": self.recommended_connectors,
            "why_it_matters": self.why_it_matters,
        }


@dataclass
class HypothesisLoopStep:
    investigation_id: str
    ach: ACHEvaluation
    confidence_cap: str
    is_tie: bool
    margin: float
    unique_root_origins: int
    gaps: list[InformationGainGap] = field(default_factory=list)
    recommended_entity: str | None = None
    recommended_connector: str | None = None
    recommended_rationale: str = ""
    should_stop: bool = False
    stop_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "leading_hypothesis": (
                {
                    "code": self.ach.leading_hypothesis.code,
                    "statement": self.ach.leading_hypothesis.statement,
                    "is_devils_advocate": self.ach.leading_hypothesis.is_devils_advocate,
                }
                if self.ach.leading_hypothesis
                else None
            ),
            "ranked_hypotheses": [
                {
                    "code": h.code,
                    "statement": h.statement,
                    "is_devils_advocate": h.is_devils_advocate,
                    "inconsistency_penalty": score,
                }
                for h, score in self.ach.ranked_hypotheses
            ],
            "is_tie": self.is_tie,
            "margin": self.margin,
            "confidence_cap": self.confidence_cap,
            "linchpins": [lp.explanation for lp in self.ach.linchpins],
            "unique_root_origins": self.unique_root_origins,
            "information_gain_gaps": [g.to_dict() for g in self.gaps],
            "recommended_next_pivot": {
                "entity_value": self.recommended_entity,
                "connector_name": self.recommended_connector,
                "rationale": self.recommended_rationale,
            },
            "should_stop": self.should_stop,
            "stop_reason": self.stop_reason,
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Hypothesis-Driven ACH Step (`{self.investigation_id[:8]}`)",
            "",
            f"- **ACH Margin:** `{self.margin}` | **Tie:** `{self.is_tie}` | **ICD 203 Confidence Cap:** `[{self.confidence_cap} Confidence]`",
            f"- **Independent Root Origins:** `{self.unique_root_origins}`",
            "",
            "## Competing Hypotheses",
            "",
            "| Code | Statement | Devil's Advocate | Inconsistency Penalty |",
            "| :--- | :--- | :---: | ---: |",
        ]
        for h, score in self.ach.ranked_hypotheses:
            da = "Yes" if h.is_devils_advocate else "No"
            lines.append(f"| `{h.code}` | {h.statement} | {da} | `{score:.3f}` |")
        if self.gaps:
            lines.extend(["", "## Ranked Information-Gain Gaps", ""])
            for g in self.gaps:
                conns = ", ".join(f"`{c}`" for c in g.recommended_connectors) or "manual review"
                lines.append(f"- **[P{g.priority} · `{g.kind}`]** {g.question} -> Recommended: {conns}")
        if self.recommended_entity and self.recommended_connector:
            lines.extend([
                "",
                "## Recommended Next Passive Pivot",
                f"- **Target:** `{self.recommended_entity}` via `{self.recommended_connector}` — {self.recommended_rationale}",
            ])
        elif self.should_stop:
            lines.extend(["", f"## Stop Recommendation", f"- {self.stop_reason}"])
        return "\n".join(lines) + "\n"


class HypothesisDrivenACHOrchestrator:
    """Deterministic ACH synthesizer + Information-Gain Gap ranker for hypothesis-first pivoting."""

    def __init__(self, ach_engine: ACHEngine | None = None) -> None:
        self.ach_engine = ach_engine or ACHEngine()

    def assess_and_propose_step(
        self,
        store: DualGraphStore,
        investigation_id: str,
        *,
        available_connectors: list[str] | None = None,
        frontier_candidates: list[tuple[EntityRecord, int, list[str]]] | None = None,
    ) -> HypothesisLoopStep:
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        overlaps = store.find_silent_overlaps(inv.id)
        fs = compile_factsheet_from_store(store, inv.id, overlaps=overlaps)
        entities = store.get_investigation_entities(inv.id)
        receipts = store.get_investigation_receipts(inv.id)
        tainted_receipts = [r for r in receipts if r.prompt_injection_hit]
        unique_roots = {r.root_origin_id for r in receipts}
        clean_unique_roots = {r.root_origin_id for r in receipts if not r.prompt_injection_hit}
        lineage = store.get_entity_fact_lineage(inv.id)
        receipt_by_id = {r.id: r for r in receipts}

        # 1. Synthesize 3 MECE case-grounded competing hypotheses (including Devil's Advocate!)
        seed_label = f"{inv.seed_type.value}:{inv.seed_value}"
        hypotheses = [
            ACHHypothesis(
                code="H1",
                statement=(
                    f"Coordinated malicious campaign / threat-actor infrastructure centered on {seed_label} "
                    "with corroborating hostile artifacts."
                ),
                is_devils_advocate=False,
            ),
            ACHHypothesis(
                code="H2",
                statement=(
                    f"Conflated multi-tenant / commercial VPS / proxy infrastructure around {seed_label} "
                    "mixing unrelated opportunistic actors or shared hosting neighbors."
                ),
                is_devils_advocate=True,
            ),
            ACHHypothesis(
                code="H3",
                statement=(
                    f"Benign infrastructure, CDN edge, sinkhole, or untrusted/poisoned reporting "
                    f"misattributing {seed_label} as malicious."
                ),
                is_devils_advocate=True,
            ),
        ]

        # 2. Score every verified [F#] fact deterministically against H1/H2/H3
        evidence_items: list[ACHEvidenceItem] = []
        has_vps_asn = any(
            is_commercial_vps_asn(
                asn=e.canonical_value if e.entity_type == EntityType.ASN else str(e.attributes.get("asn", "")),
                org=str(e.attributes.get("org", "") or e.attributes.get("as_owner", "")),
            )
            for e in entities
        )
        has_corroborated_entity = any(
            len({receipt_by_id[rid].root_origin_id for rid in lineage.get(e.id, {}).get("receipt_ids", []) if rid in receipt_by_id}) >= 2
            and e.hygiene_status == HygieneAction.ALLOW
            for e in entities
        )

        for fact in fs.facts[:24]:
            txt = fact.text
            if fact.source_name == "pivot_hygiene":
                ratings = {"H1": ACHRating.I, "H2": ACHRating.C, "H3": ACHRating.CC}
            elif fact.source_name == "institutional_memory":
                ratings = {"H1": ACHRating.CC, "H2": ACHRating.I, "H3": ACHRating.II}
            elif _EMPTY_ZERO_HIT_RE.search(txt):
                ratings = {"H1": ACHRating.N, "H2": ACHRating.N, "H3": ACHRating.C}
            elif _HIGH_SIGNAL_POSITIVE_RE.search(txt):
                # Positive threat hit strongly disconfirms benign H3, but does NOT by itself rule out H2 if multi-tenant VPS!
                ratings = {
                    "H1": ACHRating.CC,
                    "H2": ACHRating.N if has_vps_asn else ACHRating.I,
                    "H3": ACHRating.II,
                }
            else:
                ratings = {"H1": ACHRating.C, "H2": ACHRating.C, "H3": ACHRating.N}

            evidence_items.append(
                ACHEvidenceItem(
                    evidence_id=fact.id,
                    label=txt[:160],
                    admiralty_grade=fact.admiralty_grade,
                    ratings=ratings,
                )
            )

        # Explicit "Dog That Didn't Bark" (ABSENT_I) items when critical corroboration is still missing!
        if len(clean_unique_roots) <= 1:
            evidence_items.append(
                ACHEvidenceItem(
                    evidence_id="ABSENT-ORIGIN",
                    label="Independent second clean root-origin passive corroboration is currently absent.",
                    admiralty_grade="B2",
                    ratings={"H1": ACHRating.ABSENT_I, "H2": ACHRating.N, "H3": ACHRating.N},
                )
            )
        if has_vps_asn and not has_corroborated_entity:
            evidence_items.append(
                ACHEvidenceItem(
                    evidence_id="ABSENT-VPS-LINK",
                    label="Multi-tenant VPS/cloud ASN observed without cross-source dedicated infrastructure linkage.",
                    admiralty_grade="B2",
                    ratings={"H1": ACHRating.ABSENT_I, "H2": ACHRating.C, "H3": ACHRating.N},
                )
            )
        # SECURITY INVARIANT: Indirect prompt-injection taint MUST NEVER penalize H1 as disconfirming evidence!
        # Otherwise an adversary can deliberately embed prompt injection in a paste to flip auto-ACH away from H1.
        # Instead, taint is surfaced as a dedicated InformationGainGap + confidence ceiling when clean origins < 2.

        ach_eval = self.ach_engine.evaluate(hypotheses, evidence_items)
        effective_confidence_cap = ach_eval.confidence_cap
        if tainted_receipts and len(clean_unique_roots) < 2:
            effective_confidence_cap = "Low"

        # 3. Compute ranked Information-Gain Gaps
        gaps: list[InformationGainGap] = []
        gap_idx = 1

        # Build candidate map from either supplied frontier_candidates or store Active-SLAM frontier
        if frontier_candidates is not None:
            cand_list = list(frontier_candidates)
        else:
            raw_frontier = store.get_active_slam_frontier(inv.id, max_hops=inv.max_hops)
            cand_list = []
            for ent, hd, explored in raw_frontier:
                if ent.hygiene_status != HygieneAction.ALLOW:
                    continue
                prefs = PREFERRED_CONNECTORS_BY_TYPE.get(ent.entity_type, [])
                if available_connectors is not None:
                    avail_set = set(available_connectors)
                    unexplored = [c for c in prefs if c in avail_set and c not in explored]
                    for c in available_connectors:
                        if c not in explored and c not in unexplored:
                            unexplored.append(c)
                else:
                    unexplored = [c for c in prefs if c not in explored]
                if unexplored:
                    cand_list.append((ent, hd, unexplored))

        # Gap Type A: CDN / Reverse-Proxy Reroute -> Origin Unwrap (strictly CDN traps, NOT ISP/VPS PTRs or sslip.io!)
        hyg_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.HYGIENE_BLOCK)
        hyg_cat_by_val = {
            str(n.content.get("value", "")).lower(): str(n.content.get("category", "")).lower()
            for n in hyg_nodes
        }

        def _is_cdn_reroute(ent: EntityRecord) -> bool:
            if ent.hygiene_status != HygieneAction.REROUTE:
                return False
            cat = hyg_cat_by_val.get(ent.canonical_value.lower(), "")
            if cat:
                return cat.startswith("cdn_") or any(k in cat for k in ("cloudflare", "fastly", "akamai"))
            reason_low = (ent.hygiene_reason or "").lower()
            return any(k in reason_low for k in ("cdn", "cloudflare", "fastly", "akamai"))

        for ent in entities:
            if _is_cdn_reroute(ent):
                gaps.append(
                    InformationGainGap(
                        gap_id=f"G{gap_idx}",
                        priority=10,
                        kind="cdn_origin_unwrap",
                        question=(
                            f"Entity '{ent.canonical_value}' is behind a CDN/proxy trap ({ent.hygiene_reason or 'REROUTE'}). "
                            "Can CT SANs, SPF/MX records, or favicon mmh3 unwrap the dedicated origin host?"
                        ),
                        target_entity=ent.canonical_value,
                        target_entity_type=ent.entity_type.value,
                        recommended_connectors=["crt_sh", "doh", "urlscan"],
                        why_it_matters="Avoids CDN graph explosion while testing whether H1 has hidden dedicated infrastructure.",
                    )
                )
                gap_idx += 1
                break

        # Gap Type A2: Prompt-injection taint detected -> require clean out-of-band corroboration (never flip H1!)
        if tainted_receipts:
            gaps.append(
                InformationGainGap(
                    gap_id=f"G{gap_idx}",
                    priority=12,
                    kind="prompt_injection_taint_corroboration",
                    question=(
                        f"{len(tainted_receipts)} receipt(s) triggered prompt-injection quarantine "
                        f"({', '.join(r.source_name for r in tainted_receipts[:3])}). "
                        "Corroborate any claims originating solely from quarantined text via independent passive OSINT."
                    ),
                    target_entity=cand_list[0][0].canonical_value if cand_list else inv.seed_value,
                    target_entity_type=cand_list[0][0].entity_type.value if cand_list else inv.seed_type.value,
                    recommended_connectors=cand_list[0][2][:3] if cand_list else [],
                    why_it_matters="Prevents adversaries from poisoning narratives or suppressing H1 via injected instructions.",
                )
            )
            gap_idx += 1

        # Gap Type B: ACH Tie or Narrow Margin -> Break tie with independent passive source!
        if (ach_eval.is_tie or ach_eval.margin_to_runner_up < 1.0) and cand_list:
            top_ent, _, top_conns = cand_list[0]
            leader = ach_eval.leading_hypothesis.code if ach_eval.leading_hypothesis else "H1"
            runner = ach_eval.runner_up_hypothesis.code if ach_eval.runner_up_hypothesis else "H2"
            gaps.append(
                InformationGainGap(
                    gap_id=f"G{gap_idx}",
                    priority=15,
                    kind="ach_tie_breaker",
                    question=(
                        f"Competing hypotheses {leader} vs {runner} remain unresolved (margin={ach_eval.margin_to_runner_up}). "
                        f"Does independent passive telemetry on '{top_ent.canonical_value}' disconfirm {runner}?"
                    ),
                    target_entity=top_ent.canonical_value,
                    target_entity_type=top_ent.entity_type.value,
                    recommended_connectors=top_conns[:3],
                    why_it_matters=f"Required to lift ICD 203 confidence ceiling above [{ach_eval.confidence_cap} Confidence].",
                )
            )
            gap_idx += 1

        # Gap Type C: Unverified Hunting Leads awaiting secondary corroboration
        for lead in fs.hunting_leads[:2]:
            matching_cands = [
                (e, cns) for e, _, cns in cand_list if e.canonical_value.lower() == lead.technical_value.lower()
            ]
            rec_conns = matching_cands[0][1][:3] if matching_cands else PREFERRED_CONNECTORS_BY_TYPE.get(EntityType.IP, [])[:3]
            gaps.append(
                InformationGainGap(
                    gap_id=f"G{gap_idx}",
                    priority=25,
                    kind="hunting_lead_corroboration",
                    question=(
                        f"Unverified hunting lead '{lead.display_value}' lacks secondary corroboration. "
                        "Verify via passive TLS cert, OTX, or VT before promoting to Confirmed IOCs."
                    ),
                    target_entity=lead.technical_value,
                    target_entity_type=lead.ioc_type,
                    recommended_connectors=rec_conns,
                    why_it_matters="Prevents false-positive SIEM blocklists while catching true campaign pivots.",
                )
            )
            gap_idx += 1

        # Gap Type D: Single-origin blind spot
        if len(unique_roots) <= 1 and cand_list:
            ent0, _, cns0 = cand_list[0]
            gaps.append(
                InformationGainGap(
                    gap_id=f"G{gap_idx}",
                    priority=30,
                    kind="single_origin_blindspot",
                    question=(
                        f"Only {len(unique_roots)} root origin(s) collected so far; query an independent source for "
                        f"'{ent0.canonical_value}' to satisfy anti-circular Admiralty corroboration."
                    ),
                    target_entity=ent0.canonical_value,
                    target_entity_type=ent0.entity_type.value,
                    recommended_connectors=cns0[:3],
                    why_it_matters="Single-origin intelligence cannot substantiate Moderate/High analytical confidence.",
                )
            )
            gap_idx += 1

        # Gap Type E: Linchpin fragility
        for lp in ach_eval.linchpins[:1]:
            gaps.append(
                InformationGainGap(
                    gap_id=f"G{gap_idx}",
                    priority=35,
                    kind="linchpin_corroboration",
                    question=f"Single-point-of-failure Linchpin detected: {lp.explanation} Gather independent backup evidence.",
                    target_entity=cand_list[0][0].canonical_value if cand_list else inv.seed_value,
                    target_entity_type=cand_list[0][0].entity_type.value if cand_list else inv.seed_type.value,
                    recommended_connectors=cand_list[0][2][:3] if cand_list else [],
                    why_it_matters="Eliminates fragile attribution dependent on one source.",
                )
            )
            gap_idx += 1

        gaps.sort(key=lambda g: g.priority)

        # 4. Select single concrete next passive pivot (entity, connector) validated against frontier
        rec_entity: str | None = None
        rec_connector: str | None = None
        rec_rationale = ""
        cand_by_val = {e.canonical_value.lower(): (e, cns) for e, _, cns in cand_list}

        for gap in gaps:
            if gap.target_entity and gap.target_entity.lower() in cand_by_val:
                ent_obj, valid_conns = cand_by_val[gap.target_entity.lower()]
                picked_conn = next((c for c in gap.recommended_connectors if c in valid_conns), valid_conns[0])
                rec_entity = ent_obj.canonical_value
                rec_connector = picked_conn
                rec_rationale = f"[{gap.kind}] {gap.question}"
                break

        if rec_entity is None and cand_list:
            ent_obj, _, valid_conns = cand_list[0]
            rec_entity = ent_obj.canonical_value
            rec_connector = valid_conns[0]
            rec_rationale = "Active-SLAM top Pivot Quality Score candidate to expand verified evidence."

        should_stop = False
        stop_reason = ""
        if rec_entity is None:
            should_stop = True
            stop_reason = (
                "No remaining clean unexplored passive pivots within max_hops; "
                f"proceed to linted report under [{effective_confidence_cap} Confidence]."
            )
        elif not ach_eval.is_tie and ach_eval.margin_to_runner_up >= 1.5 and not ach_eval.linchpins and len(clean_unique_roots) >= 2:
            should_stop = True
            stop_reason = (
                f"ACH leading hypothesis {ach_eval.leading_hypothesis.code if ach_eval.leading_hypothesis else 'H1'} "
                f"achieved strong margin ({ach_eval.margin_to_runner_up}) with >=2 independent origins and zero Linchpins."
            )

        return HypothesisLoopStep(
            investigation_id=inv.id,
            ach=ach_eval,
            confidence_cap=effective_confidence_cap,
            is_tie=ach_eval.is_tie,
            margin=ach_eval.margin_to_runner_up,
            unique_root_origins=len(unique_roots),
            gaps=gaps,
            recommended_entity=rec_entity,
            recommended_connector=rec_connector,
            recommended_rationale=rec_rationale,
            should_stop=should_stop,
            stop_reason=stop_reason,
        )
