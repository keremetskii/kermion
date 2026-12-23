"""Autonomous LLM Planner & Devil's Advocate ACH Generator (ARTEX Strategist Pattern).

Replaces rigid FIFO frontier ordering with intent-scoped LLM strategic reasoning:
1. Receives ONLY a compact, untainted Active-SLAM subgraph projection + Analyst Hints
   (prevents context bloat & indirect prompt injection).
2. Outputs strict JSON selecting the highest-value next `(entity, connector)` Intent
   with explicit rationale (validated deterministically against actual frontier & Pivot Hygiene!).
3. Can autonomously propose MECE Competing Hypotheses + an adversarial Devil's Advocate
   falsification matrix evaluated deterministically by `ACHEngine`.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any

from .ach import ACHEngine, ACHEvaluation, ACHEvidenceItem, ACHHypothesis
from .hypothesis_loop import HypothesisDrivenACHOrchestrator
from .llm import LLMRouter
from .models import ACHRating, EntityRecord, ExplorationNodeType, HygieneAction, TLPLevel
from .rsi import RSILessonStore
from .storage import DualGraphStore


def _extract_json_block(text: str) -> Any:
    cleaned = text.strip()
    fence = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned)
    if fence:
        cleaned = fence.group(1).strip()
    return json.loads(cleaned)


@dataclass
class PlannedIntentDecision:
    entity_value: str
    connector_name: str
    rationale: str
    working_hypothesis: str = ""
    evidence_gap: str = ""
    stop_investigation: bool = False


_LOW_SIGNAL_EVIDENCE_RE = re.compile(
    r"(?:returned\s+0\b|matched\s+0\b|has\s+no\s+(?:passive|indexed)\s+record|"
    r"0\s+pulse\(s\),\s*0\s+passive\s+DNS|returned\s+HTTP\s+40[13]|"
    r"malicious=0,\s+suspicious=0|not\s+currently\s+listed)",
    re.I,
)


def _select_high_signal_facts(store: DualGraphStore, investigation_id: str, limit: int = 16) -> list[dict[str, str]]:
    """Prioritize high-signal positive telemetry (pulses, CVEs, Shodan ports, VT hits, RDAP) over empty zero-hit facts."""
    fact_nodes = store.get_exploration_nodes(investigation_id, ExplorationNodeType.FACT)
    receipts = store.get_investigation_receipts(investigation_id)
    rec_map = {r.id: r for r in receipts}

    scored: list[tuple[int, int, str, str]] = []
    idx = 0
    for fn in fact_nodes:
        rec = rec_map.get(fn.evidence_receipt_id or "")
        grade = fn.admiralty_grade or (f"{rec.source_reliability}3" if rec else "C3")
        for ft in fn.content.get("facts", []):
            txt = str(ft)[:260]
            idx += 1
            rank = 1 if _LOW_SIGNAL_EVIDENCE_RE.search(txt) else 0
            scored.append((rank, idx, txt, grade))

    scored.sort(key=lambda t: (t[0], t[1]))
    return [
        {"id": f"E{i}", "label": txt, "admiralty": grade}
        for i, (_, _, txt, grade) in enumerate(scored[:limit], start=1)
    ]


class AutonomousLLMPlanner:
    """Strategist Agent that steers Kermion's Dual-Graph frontier & spawns Devil's Advocate ACH."""

    def __init__(self, router: LLMRouter, rsi_mode: str | None = None) -> None:
        self.router = router
        self.rsi_mode = rsi_mode
        self.ach_engine = ACHEngine()
        self.hypothesis_orchestrator = HypothesisDrivenACHOrchestrator(ach_engine=self.ach_engine)

    def get_telemetry_summary(self) -> dict[str, Any]:
        """Return size-only prompt, cache-hit, and latency telemetry from the attached LLMRouter."""
        return self.router.telemetry.summary()

    def choose_next_intent(
        self,
        store: DualGraphStore,
        investigation_id: str,
        candidates: list[tuple[EntityRecord, int, list[str]]],
    ) -> PlannedIntentDecision | None:
        """Ask the Strategist LLM to rank & pick the single best next atomic Intent."""
        if not candidates:
            return None
        inv = store.get_investigation(investigation_id)
        if not inv:
            return None

        # Run deterministic ACH + Information-Gain Gap analysis BEFORE asking the LLM!
        hyp_step = self.hypothesis_orchestrator.assess_and_propose_step(
            store, inv.id, frontier_candidates=candidates
        )
        # Retrieve evidence-gated RSI prior outcomes under configured mode (off | shadow | inject)
        rsi_store = RSILessonStore(store=store)
        rsi_block, _, _ = rsi_store.select_and_render_block(
            investigation_id=inv.id,
            context_query=f"{inv.objective} {inv.seed_value}",
            mode=self.rsi_mode,
        )

        hints = [
            h.content.get("hint", "")
            for h in store.get_exploration_nodes(inv.id, ExplorationNodeType.HINT)
        ]
        prior_hyps = [
            h.title
            for h in store.get_exploration_nodes(inv.id, ExplorationNodeType.HYPOTHESIS)
        ][-4:]
        high_signal_facts = _select_high_signal_facts(store, inv.id, limit=10)

        # Stratified frontier view: round-robin across entity types so 16 CVEs can NEVER starve seed IPs/Domains/Certs!
        by_type: dict[str, list[tuple[EntityRecord, int, list[str]]]] = {}
        for item in candidates:
            by_type.setdefault(item[0].entity_type.value, []).append(item)
        stratified: list[tuple[EntityRecord, int, list[str]]] = []
        idx_rr = 0
        while len(stratified) < 14:
            added = False
            for et_key in list(by_type.keys()):
                bucket = by_type[et_key]
                if idx_rr < len(bucket):
                    stratified.append(bucket[idx_rr])
                    added = True
                    if len(stratified) >= 14:
                        break
            if not added:
                break
            idx_rr += 1

        # Build compact, intent-scoped projection WITH collected evidence, working hypotheses & ACH gaps!
        cand_view = [
            {
                "entity_type": ent.entity_type.value,
                "value": ent.canonical_value,
                "hop": hop,
                "pivot_quality_score": ent.pivot_quality_score,
                "available_connectors": conns,
            }
            for ent, hop, conns in stratified
        ]

        sys_prompt = (
            "You are the Kermion Hypothesis-Driven CTI Strategist. Reason strictly from the collected facts, "
            "live ACH tie/margin status, and ranked Information-Gain Gaps to pick the SINGLE highest-value "
            "next passive pivot `(entity_value, connector_name)` that best falsifies competing hypotheses. "
            "Prioritize connectors likely to yield independent infrastructure/campaign links (alienvault_otx, shodan_api, "
            "virustotal_passive, rdap, doh, cisa_kev, first_epss) over empty sources. "
            "Respond ONLY with valid JSON: "
            '{"working_hypothesis": "concise current theory grounded in facts", '
            '"evidence_gap": "what single question this pivot answers", '
            '"entity_value": "...", "connector_name": "...", "rationale": "...", "stop_investigation": false}'
        )
        user_prompt = json.dumps(
            {
                "objective": inv.objective,
                "analyst_hints": hints,
                "prior_working_hypotheses": prior_hyps,
                "live_ach_status": {
                    "is_tie": hyp_step.is_tie,
                    "margin": hyp_step.margin,
                    "confidence_cap": hyp_step.confidence_cap,
                    "unique_root_origins": hyp_step.unique_root_origins,
                    "top_gaps": [g.to_dict() for g in hyp_step.gaps[:3]],
                },
                "collected_high_signal_facts": high_signal_facts,
                "budget_remaining": max(0, inv.max_intents - inv.intents_executed),
                "candidates": cand_view,
            },
            ensure_ascii=False,
        )

        try:
            # Keep `sys_prompt` byte-identical for KV cache hits; pass dynamic RSI block in `system_dynamic_tail`
            resp = self.router.complete(
                sys_prompt,
                user_prompt,
                tlp=inv.tlp_level,
                role="fast",
                system_dynamic_tail=rsi_block or None,
            )
            parsed = _extract_json_block(resp.text)
            if parsed.get("stop_investigation") is True:
                return PlannedIntentDecision(
                    "",
                    "",
                    str(parsed.get("rationale", "Goal met")),
                    working_hypothesis=str(parsed.get("working_hypothesis", "")),
                    evidence_gap=str(parsed.get("evidence_gap", "")),
                    stop_investigation=True,
                )
            chosen_val = str(parsed.get("entity_value", "")).strip()
            chosen_conn = str(parsed.get("connector_name", "")).strip()
            # Deterministic verification: LLM can ONLY pick an actual valid (entity, connector) pair!
            for ent, _, conns in candidates:
                if ent.canonical_value == chosen_val and chosen_conn in conns:
                    return PlannedIntentDecision(
                        entity_value=chosen_val,
                        connector_name=chosen_conn,
                        rationale=str(parsed.get("rationale", "LLM strategist pick")),
                        working_hypothesis=str(parsed.get("working_hypothesis", "")),
                        evidence_gap=str(parsed.get("evidence_gap", "")),
                    )
        except Exception:
            pass

        # Deterministic safe fallback: prefer ACH gap-breaking pivot if valid, else top Pivot Quality Score
        if hyp_step.recommended_entity and hyp_step.recommended_connector:
            for ent, _, conns in candidates:
                if ent.canonical_value == hyp_step.recommended_entity and hyp_step.recommended_connector in conns:
                    return PlannedIntentDecision(
                        entity_value=ent.canonical_value,
                        connector_name=hyp_step.recommended_connector,
                        rationale=hyp_step.recommended_rationale,
                        working_hypothesis=(
                            hyp_step.ach.leading_hypothesis.statement if hyp_step.ach.leading_hypothesis else ""
                        ),
                        evidence_gap=hyp_step.gaps[0].question if hyp_step.gaps else "",
                    )

        top_ent, _, top_conns = candidates[0]
        return PlannedIntentDecision(
            entity_value=top_ent.canonical_value,
            connector_name=top_conns[0],
            rationale="Deterministic Active-SLAM fallback (highest Pivot Quality Score).",
        )

    def generate_devils_advocate_ach(
        self,
        store: DualGraphStore,
        investigation_id: str,
    ) -> ACHEvaluation:
        """Autonomously generate MECE hypotheses + Devil's Advocate & score deterministically."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation {investigation_id} not found.")

        entities = [e for e in store.get_investigation_entities(inv.id) if e.hygiene_status != HygieneAction.BLOCK]
        evidence_summary = _select_high_signal_facts(store, inv.id, limit=16)

        sys_prompt = (
            "You are an isolated CTI Devil's Advocate analyst executing Richards Heuer's Analysis of Competing Hypotheses (ACH). "
            "Propose 3 mutually exclusive hypotheses (H1 primary, H2 competing actor/motive/conflation, H3 benign/coincidence/false-flag) "
            "grounded STRICTLY in the provided evidence (NEVER invent named threat groups or malware families absent from the evidence!). "
            "Score each evidence item using strictly CC, C, N, I, II, or ABSENT_I. "
            "Return ONLY valid JSON: "
            '{"hypotheses": [{"code":"H1","statement":"...","is_devils_advocate":false}], '
            '"scores": [{"evidence_id":"E1","ratings":{"H1":"CC","H2":"I","H3":"II"}}]}'
        )
        user_prompt = json.dumps(
            {
                "objective": inv.objective,
                "clean_entities": [f"{e.entity_type.value}:{e.canonical_value}" for e in entities[:20]],
                "evidence": evidence_summary,
            },
            ensure_ascii=False,
        )

        hyps: list[ACHHypothesis] = []
        items: list[ACHEvidenceItem] = []

        try:
            resp = self.router.complete(sys_prompt, user_prompt, tlp=inv.tlp_level, role="ach")
            parsed = _extract_json_block(resp.text)
            for h in parsed.get("hypotheses", []):
                hyps.append(
                    ACHHypothesis(
                        code=str(h["code"]),
                        statement=str(h["statement"]),
                        is_devils_advocate=bool(h.get("is_devils_advocate", False)),
                    )
                )
            ev_lookup = {e["id"]: e for e in evidence_summary}
            for sc in parsed.get("scores", []):
                eid = str(sc.get("evidence_id", ""))
                meta = ev_lookup.get(eid)
                if not meta:
                    continue
                ratings: dict[str, ACHRating] = {}
                for hcode, rval in (sc.get("ratings") or {}).items():
                    try:
                        ratings[str(hcode)] = ACHRating(str(rval))
                    except ValueError:
                        ratings[str(hcode)] = ACHRating.N
                items.append(
                    ACHEvidenceItem(
                        evidence_id=eid,
                        label=meta["label"],
                        admiralty_grade=meta["admiralty"],
                        ratings=ratings,
                    )
                )
        except Exception:
            pass

        # Safe deterministic fallback if LLM output was unavailable or unparseable
        if not hyps:
            hyps = [
                ACHHypothesis("H1", "Financially motivated cybercrime / phishing-stealer cluster", False),
                ACHHypothesis("H2", "Targeted espionage intrusion set (APT)", True),
                ACHHypothesis("H3", "Unrelated shared commodity hosting / coincidence", True),
            ]
            for ev in evidence_summary[:5]:
                items.append(
                    ACHEvidenceItem(
                        evidence_id=ev["id"],
                        label=ev["label"],
                        admiralty_grade=ev["admiralty"],
                        ratings={"H1": ACHRating.C, "H2": ACHRating.N, "H3": ACHRating.I},
                    )
                )

        return self.ach_engine.evaluate(hyps, items)
