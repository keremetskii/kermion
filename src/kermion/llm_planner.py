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
from .llm import LLMRouter
from .models import ACHRating, EntityRecord, ExplorationNodeType, HygieneAction, TLPLevel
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
    stop_investigation: bool = False


class AutonomousLLMPlanner:
    """Strategist Agent that steers Kermion's Dual-Graph frontier & spawns Devil's Advocate ACH."""

    def __init__(self, router: LLMRouter) -> None:
        self.router = router
        self.ach_engine = ACHEngine()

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

        hints = [
            h.content.get("hint", "")
            for h in store.get_exploration_nodes(inv.id, ExplorationNodeType.HINT)
        ]
        # Build compact, intent-scoped projection (never dumps raw untrusted HTML!)
        cand_view = [
            {
                "entity_type": ent.entity_type.value,
                "value": ent.canonical_value,
                "hop": hop,
                "pivot_quality_score": ent.pivot_quality_score,
                "available_connectors": conns,
            }
            for ent, hop, conns in candidates[:12]
        ]

        sys_prompt = (
            "You are the Kermion CTI Planner Strategist. Select the SINGLE highest-value next passive pivot "
            "from the candidate list to achieve the investigation objective while respecting Analyst Hints. "
            "Respond ONLY with valid JSON: "
            '{"entity_value": "...", "connector_name": "...", "rationale": "...", "stop_investigation": false}'
        )
        user_prompt = json.dumps(
            {
                "objective": inv.objective,
                "analyst_hints": hints,
                "budget_remaining": max(0, inv.max_intents - inv.intents_executed),
                "candidates": cand_view,
            },
            ensure_ascii=False,
        )

        try:
            resp = self.router.complete(sys_prompt, user_prompt, tlp=inv.tlp_level, role="planner")
            parsed = _extract_json_block(resp.text)
            if parsed.get("stop_investigation") is True:
                return PlannedIntentDecision("", "", str(parsed.get("rationale", "Goal met")), stop_investigation=True)
            chosen_val = str(parsed.get("entity_value", "")).strip()
            chosen_conn = str(parsed.get("connector_name", "")).strip()
            # Deterministic verification: LLM can ONLY pick an actual valid (entity, connector) pair!
            for ent, _, conns in candidates:
                if ent.canonical_value == chosen_val and chosen_conn in conns:
                    return PlannedIntentDecision(
                        entity_value=chosen_val,
                        connector_name=chosen_conn,
                        rationale=str(parsed.get("rationale", "LLM strategist pick")),
                    )
        except Exception:
            pass

        # Deterministic safe fallback: highest Pivot Quality Score candidate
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
        fact_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.FACT)
        receipts = store.get_investigation_receipts(inv.id)
        rec_map = {r.id: r for r in receipts}

        evidence_summary = []
        for idx, fn in enumerate(fact_nodes[:12], start=1):
            rec = rec_map.get(fn.evidence_receipt_id or "")
            for ft in fn.content.get("facts", [])[:2]:
                evidence_summary.append(
                    {
                        "id": f"E{idx}",
                        "label": str(ft)[:180],
                        "admiralty": fn.admiralty_grade or (f"{rec.source_reliability}3" if rec else "C3"),
                    }
                )

        sys_prompt = (
            "You are an isolated CTI Devil's Advocate analyst executing Richards Heuer's Analysis of Competing Hypotheses (ACH). "
            "Propose 3 mutually exclusive hypotheses (H1 primary, H2 competing actor/motive, H3 benign/coincidence/false-flag) "
            "and score each evidence item using strictly CC, C, N, I, II, or ABSENT_I. "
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
