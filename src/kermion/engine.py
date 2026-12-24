"""ARTEX-Style Event-Driven Planner-Worker CTI Investigation Engine.

Key architectural properties inherited from ARTEX & adapted for defensive CTI:
- **Planner** is the sole producer of short atomic `Intents` using the Active-SLAM frontier.
- **Pivot Hygiene Gate** runs deterministically BEFORE every pivot (blocking sinkholes,
  parking, metadata/RFC1918 SSRF, and auto-rerouting Cloudflare/CDN edge IPs).
- **Ephemeral Workers** execute one atomic Intent, persist an immutable SHA-256
  `EvidenceReceipt`, write deduplicated entities/edges to Threat Reality Graph, and wake Planner.
- **Human-in-the-Loop Steering:** supports `inject_hint()`, `pause()`, `resume()`, and
  hard TLP 2.0 / Passive-First enforcement + hash-chained audit logging.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from .ach import ACHEngine, ACHEvaluation, ACHEvaluation as _ACHEval, ACHEvidenceItem, ACHHypothesis
from .admiralty import grade_claim_from_receipts, lookup_source_reliability
from .connectors.base import BaseConnector
from .connectors.local_ingest import LocalTextIngestConnector
from .hygiene import PivotHygieneEngine
from .models import (
    EntityRecord,
    EntityType,
    ExplorationNodeType,
    HygieneAction,
    Investigation,
    NodeStatus,
    PAPMode,
    TLPLevel,
    normalize_entity_value,
)
from .policy import SecurityPolicyEngine
from .storage import DualGraphStore, SilentOverlap


_URL_SECRET_RE = re.compile(
    r"([?&](?:key|api_key|apikey|token|access_token|secret|auth|password)=)[^&\s'\"\)\],]+",
    re.I,
)


def redact_error_secrets(text: str) -> str:
    """Scrub API keys and secrets from URL query parameters inside exception strings."""
    return _URL_SECRET_RE.sub(r"\1REDACTED", text)


@dataclass
class InvestigationSummary:
    investigation: Investigation
    entities_count: int
    relationships_count: int
    receipts_count: int
    hygiene_interventions: int
    policy_blocks: int
    silent_overlaps: list[SilentOverlap] = field(default_factory=list)
    ach_evaluation: ACHEvaluation | None = None
    audit_chain_valid: bool = True
    connectors_attempted: int = 0
    connectors_succeeded: int = 0
    connectors_failed: int = 0
    worker_errors: list[dict[str, str]] = field(default_factory=list)
    unexplored_remaining: int = 0


class KermionEngine:
    """Event-driven Dual-Graph CTI Planner-Worker orchestrator."""

    def __init__(
        self,
        store: DualGraphStore,
        connectors: list[BaseConnector] | None = None,
        hygiene: PivotHygieneEngine | None = None,
        policy: SecurityPolicyEngine | None = None,
        llm_planner: Any | None = None,
        osint_cache: Any | None = None,
    ) -> None:
        self.store = store
        self.connectors: dict[str, BaseConnector] = {c.name: c for c in (connectors or [])}
        self.hygiene = hygiene or PivotHygieneEngine()
        self.policy = policy or SecurityPolicyEngine()
        self.llm_planner = llm_planner
        self.osint_cache = osint_cache
        self.ach_engine = ACHEngine()
        self.local_ingestor = LocalTextIngestConnector(policy=self.policy)

    def register_connector(self, connector: BaseConnector) -> None:
        self.connectors[connector.name] = connector

    # ------------------------------------------------------------------
    # Human-in-the-Loop Steering (ARTEX-style Hints & Pause/Resume)
    # ------------------------------------------------------------------
    def inject_hint(
        self,
        investigation_id: str,
        hint_text: str,
        priority: int = 95,
        actor: str = "analyst_hitl",
    ) -> str:
        node = self.store.add_exploration_node(
            investigation_id=investigation_id,
            node_type=ExplorationNodeType.HINT,
            title="Analyst HITL Hint",
            status=NodeStatus.COMPLETED,
            priority=priority,
            content={"hint": hint_text, "actor": actor},
        )
        self.store.append_audit(
            event_type="analyst_hint_injected",
            actor=actor,
            payload={"hint": hint_text, "node_id": node.id},
            investigation_id=investigation_id,
        )
        return node.id

    def pause(self, investigation_id: str, actor: str = "analyst_hitl") -> None:
        self.store.update_investigation_status(investigation_id, "paused")
        self.store.append_audit(
            event_type="investigation_paused",
            actor=actor,
            payload={},
            investigation_id=investigation_id,
        )

    def resume(self, investigation_id: str, actor: str = "analyst_hitl") -> None:
        self.store.update_investigation_status(investigation_id, "running")
        self.store.append_audit(
            event_type="investigation_resumed",
            actor=actor,
            payload={},
            investigation_id=investigation_id,
        )

    # ------------------------------------------------------------------
    # Seed & Local Report Ingestion
    # ------------------------------------------------------------------
    def start_investigation(
        self,
        title: str,
        objective: str,
        seed_type: EntityType,
        seed_value: str,
        tlp_level: TLPLevel = TLPLevel.CLEAR,
        pap_mode: PAPMode = PAPMode.PASSIVE_ONLY,
        max_hops: int = 2,
        max_intents: int = 30,
    ) -> Investigation:
        inv = self.store.create_investigation(
            title=title,
            objective=objective,
            seed_type=seed_type,
            seed_value=seed_value,
            tlp_level=tlp_level,
            pap_mode=pap_mode,
            max_hops=max_hops,
            max_intents=max_intents,
        )
        goal_node = self.store.add_exploration_node(
            investigation_id=inv.id,
            node_type=ExplorationNodeType.GOAL,
            title=f"Goal: {objective}",
            status=NodeStatus.RUNNING,
            priority=100,
            hop_depth=0,
            content={"seed_type": seed_type.value, "seed_value": inv.seed_value},
        )

        # Evaluate Pivot Hygiene on initial seed and anchor to Goal
        verdict = self.hygiene.evaluate(seed_type, inv.seed_value)
        seed_entity = self.store.upsert_entity(
            entity_type=seed_type,
            value=inv.seed_value,
            tlp_level=tlp_level,
            pivot_quality_score=verdict.pivot_quality_score,
            hygiene_status=verdict.action,
            hygiene_reason=verdict.reason,
        )
        self.store.anchor_entity(inv.id, goal_node.id, seed_entity.id, hop_depth=0)
        return inv

    def ingest_local_text(
        self,
        investigation_id: str,
        raw_text: str,
        source_label: str = "analyst_report",
    ) -> int:
        """Deterministically ingest untrusted report/config text under CaMeL quarantine."""
        inv = self.store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation {investigation_id} not found.")

        result = self.local_ingestor.parse_text(raw_text, source_label=source_label)
        from .models import EvidenceReceipt

        receipt = EvidenceReceipt.mint(
            investigation_id=inv.id,
            source_name=result.source_name,
            source_reliability=lookup_source_reliability(result.source_name),
            query_ref=result.query_ref,
            raw_payload=result.raw_payload,
            tlp_level=inv.tlp_level,
            tainted_untrusted=result.tainted_untrusted,
            prompt_injection_hit=result.prompt_injection_hit,
        )
        self.store.save_receipt(receipt)

        fact_node = self.store.add_exploration_node(
            investigation_id=inv.id,
            node_type=ExplorationNodeType.FACT,
            title=f"Local Ingestion: {source_label}",
            status=NodeStatus.COMPLETED,
            hop_depth=0,
            content={"facts": result.facts, "prompt_injection_hit": result.prompt_injection_hit},
            admiralty_grade=f"{receipt.source_reliability}3",
            evidence_receipt_id=receipt.id,
        )

        count = 0
        for etype, val, attrs in result.entities:
            verdict = self.hygiene.evaluate(etype, val, attrs)
            ent = self.store.upsert_entity(
                entity_type=etype,
                value=val,
                tlp_level=inv.tlp_level,
                pivot_quality_score=verdict.pivot_quality_score,
                hygiene_status=verdict.action,
                hygiene_reason=verdict.reason,
                attributes=attrs,
            )
            self.store.anchor_entity(inv.id, fact_node.id, ent.id, hop_depth=0)
            count += 1

        self.store.append_audit(
            event_type="local_text_ingested",
            actor="worker:local_report_ingest",
            payload={
                "source_label": source_label,
                "receipt_sha256": receipt.content_sha256,
                "entities_extracted": count,
                "prompt_injection_hit": result.prompt_injection_hit,
            },
            investigation_id=inv.id,
        )
        return count

    def ingest_file(
        self,
        investigation_id: str,
        file_path: str | Any,
    ) -> dict[str, int]:
        """Ingest PDF, DOCX, HTML (w/ ClickFix/HTML Smuggling), Sandbox JSON (CAPE/Triage), or text safely."""
        from pathlib import Path

        from .connectors.doc_ingest import DocumentAndSandboxIngestor
        from .models import EvidenceReceipt

        inv = self.store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation {investigation_id} not found.")

        p = Path(file_path)
        ingestor = DocumentAndSandboxIngestor(policy=self.policy)
        result = ingestor.ingest_file(p)

        receipt = EvidenceReceipt.mint(
            investigation_id=inv.id,
            source_name=result.source_name,
            source_reliability=lookup_source_reliability(result.source_name),
            query_ref=result.query_ref,
            raw_payload=result.raw_payload,
            tlp_level=inv.tlp_level,
            tainted_untrusted=result.tainted_untrusted,
            prompt_injection_hit=result.prompt_injection_hit,
        )
        self.store.save_receipt(receipt)

        fact_node = self.store.add_exploration_node(
            investigation_id=inv.id,
            node_type=ExplorationNodeType.FACT,
            title=f"Document/Sandbox Ingestion: {p.name}",
            status=NodeStatus.COMPLETED,
            hop_depth=0,
            content={"facts": result.facts, "prompt_injection_hit": result.prompt_injection_hit},
            admiralty_grade=f"{receipt.source_reliability}3",
            evidence_receipt_id=receipt.id,
        )

        ent_cache: dict[tuple[EntityType, str], EntityRecord] = {}
        ent_count = 0
        for etype, val, attrs in result.entities:
            verdict = self.hygiene.evaluate(etype, val, attrs)
            ent = self.store.upsert_entity(
                entity_type=etype,
                value=val,
                tlp_level=inv.tlp_level,
                pivot_quality_score=verdict.pivot_quality_score,
                hygiene_status=verdict.action,
                hygiene_reason=verdict.reason,
                attributes=attrs,
            )
            self.store.anchor_entity(inv.id, fact_node.id, ent.id, hop_depth=0)
            ent_cache[(etype, normalize_entity_value(etype, val))] = ent
            ent_count += 1

        rel_count = 0
        for s_et, s_val, rtype, t_et, t_val, r_attrs in result.relationships:
            s_ent = ent_cache.get((s_et, normalize_entity_value(s_et, s_val)))
            t_ent = ent_cache.get((t_et, normalize_entity_value(t_et, t_val)))
            if s_ent and t_ent:
                self.store.add_relationship(
                    source_entity_id=s_ent.id,
                    target_entity_id=t_ent.id,
                    rel_type=rtype,
                    evidence_receipt_id=receipt.id,
                    admiralty_grade=f"{receipt.source_reliability}3",
                    attributes=r_attrs,
                )
                rel_count += 1

        self.store.append_audit(
            event_type="local_file_ingested",
            actor=f"worker:{result.source_name}",
            payload={
                "filename": p.name,
                "receipt_sha256": receipt.content_sha256,
                "entities_extracted": ent_count,
                "relationships_extracted": rel_count,
                "prompt_injection_hit": result.prompt_injection_hit,
            },
            investigation_id=inv.id,
        )
        return {"entities_extracted": ent_count, "relationships_extracted": rel_count}

    def ingest_seeds(
        self,
        investigation_id: str,
        seeds: list[tuple[EntityType, str]],
        source_label: str = "batch_seed_list",
    ) -> int:
        """Anchor a batch of multi-seed indicators cleanly at hop 0 with a single SHA-256 receipt."""
        from .models import EvidenceReceipt

        inv = self.store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation {investigation_id} not found.")

        receipt = EvidenceReceipt.mint(
            investigation_id=inv.id,
            source_name="local_report_ingest",
            source_reliability="B",
            query_ref=f"local://{source_label}",
            raw_payload={"source_label": source_label, "seeds": [(et.value, v) for et, v in seeds]},
            tlp_level=inv.tlp_level,
            tainted_untrusted=False,
        )
        self.store.save_receipt(receipt)

        fact_node = self.store.add_exploration_node(
            investigation_id=inv.id,
            node_type=ExplorationNodeType.FACT,
            title=f"Batch Seed Ingestion: {source_label}",
            status=NodeStatus.COMPLETED,
            hop_depth=0,
            content={"facts": [f"Ingested {len(seeds)} batch seed indicator(s) from '{source_label}'."]},
            admiralty_grade="B2",
            evidence_receipt_id=receipt.id,
        )

        added = 0
        for etype, val in seeds:
            verdict = self.hygiene.evaluate(etype, val)
            ent = self.store.upsert_entity(
                entity_type=etype,
                value=val,
                tlp_level=inv.tlp_level,
                pivot_quality_score=verdict.pivot_quality_score,
                hygiene_status=verdict.action,
                hygiene_reason=verdict.reason,
                attributes={"source": source_label, "batch_seed": True},
            )
            self.store.anchor_entity(inv.id, fact_node.id, ent.id, hop_depth=0)
            added += 1
        return added

    # ------------------------------------------------------------------
    # Event-Driven Planner-Worker Loop (Active-SLAM + Pivot Hygiene Gate)
    # ------------------------------------------------------------------
    def run_autonomous_loop(
        self,
        investigation_id: str,
        hitl_approval_token: str | None = None,
    ) -> InvestigationSummary:
        inv = self.store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation {investigation_id} not found.")

        hygiene_interventions = 0
        policy_blocks = 0
        connectors_attempted = 0
        connectors_succeeded = 0
        connectors_failed = 0
        worker_errors: list[dict[str, str]] = []
        intents_run = inv.intents_executed
        hygiene_recorded_entities: set[str] = set()

        while intents_run < inv.max_intents:
            inv = self.store.get_investigation(investigation_id)
            assert inv is not None
            if inv.status == "paused":
                break

            # Planner reads Active-SLAM frontier ordered by Pivot Quality Score DESC, hop ASC
            frontier = self.store.get_active_slam_frontier(investigation_id, max_hops=inv.max_hops)
            dispatched = False
            actionable: list[tuple[EntityRecord, int, list[str]]] = []

            for entity, hop_depth, explored_connectors in frontier:
                # Re-evaluate Pivot Hygiene with latest accumulated entity attributes (e.g. nameservers, PTRs!)
                verdict = self.hygiene.evaluate(entity.entity_type, entity.canonical_value, entity.attributes)
                if verdict.action != entity.hygiene_status or verdict.pivot_quality_score != entity.pivot_quality_score:
                    entity = self.store.upsert_entity(
                        entity_type=entity.entity_type,
                        value=entity.canonical_value,
                        tlp_level=inv.tlp_level,
                        pivot_quality_score=verdict.pivot_quality_score,
                        hygiene_status=verdict.action,
                        hygiene_reason=verdict.reason,
                    )

                if verdict.action in (HygieneAction.BLOCK, HygieneAction.REROUTE):
                    if entity.id not in hygiene_recorded_entities:
                        hygiene_recorded_entities.add(entity.id)
                        hygiene_interventions += 1
                        self.store.add_exploration_node(
                            investigation_id=inv.id,
                            node_type=ExplorationNodeType.HYGIENE_BLOCK,
                            title=f"Pivot Hygiene {verdict.action.value.upper()}: {entity.canonical_value}",
                            status=NodeStatus.BLOCKED,
                            hop_depth=hop_depth,
                            content={
                                "entity_type": entity.entity_type.value,
                                "value": entity.canonical_value,
                                "category": verdict.category,
                                "reason": verdict.reason,
                                "pivot_quality_score": verdict.pivot_quality_score,
                                "reroute_suggestions": verdict.reroute_suggestions,
                            },
                        )
                        self.store.append_audit(
                            event_type="pivot_hygiene_intervention",
                            actor="planner:pivot_hygiene",
                            payload={
                                "entity": f"{entity.entity_type.value}:{entity.canonical_value}",
                                "action": verdict.action.value,
                                "category": verdict.category,
                                "reroute_suggestions": verdict.reroute_suggestions,
                            },
                            investigation_id=inv.id,
                        )
                    # Do NOT pivot raw IPs/domains blocked or flagged as CDN/shared-hosting traps!
                    continue

                # Collect unexplored supported connectors for this clean frontier entity.
                # INTERNAL_ASSET Firewall: RFC1918 private IPs may ONLY query internal (non-external) connectors!
                is_internal_asset = verdict.category == "internal_rfc1918_asset"
                candidate_names = [
                    name for name, c in self.connectors.items()
                    if c.supports(entity.entity_type)
                    and name not in explored_connectors
                    and (not is_internal_asset or not c.is_external)
                ]
                if candidate_names:
                    actionable.append((entity, hop_depth, candidate_names))

            if actionable:
                # Choose next Intent via Autonomous LLM Strategist (if configured) or Active-SLAM top score
                chosen_entity, hop_depth, chosen_conn_name = actionable[0][0], actionable[0][1], actionable[0][2][0]
                planner_rationale = "Active-SLAM highest pivot quality"
                if self.llm_planner is not None:
                    pick = self.llm_planner.choose_next_intent(self.store, inv.id, actionable)
                    if pick and pick.stop_investigation:
                        self.store.append_audit(
                            event_type="llm_planner_stopped",
                            actor="planner:llm_strategist",
                            payload={"rationale": pick.rationale},
                            investigation_id=inv.id,
                        )
                        break
                    if pick:
                        if getattr(pick, "working_hypothesis", ""):
                            wh_text = pick.working_hypothesis.strip()[:220]
                            existing_hyps = {
                                h.title for h in self.store.get_exploration_nodes(inv.id, ExplorationNodeType.HYPOTHESIS)
                            }
                            if wh_text and wh_text not in existing_hyps:
                                self.store.add_exploration_node(
                                    investigation_id=inv.id,
                                    node_type=ExplorationNodeType.HYPOTHESIS,
                                    title=wh_text,
                                    status=NodeStatus.RUNNING,
                                    hop_depth=hop_depth,
                                    content={
                                        "working_hypothesis": wh_text,
                                        "evidence_gap": getattr(pick, "evidence_gap", ""),
                                        "target": f"{pick.entity_value}:{pick.connector_name}",
                                    },
                                )
                        for ent, hd, cnames in actionable:
                            if ent.canonical_value == pick.entity_value and pick.connector_name in cnames:
                                chosen_entity, hop_depth, chosen_conn_name = ent, hd, pick.connector_name
                                planner_rationale = pick.rationale
                                break

                entity = chosen_entity
                connector = self.connectors[chosen_conn_name]
                intent_node = self.store.add_exploration_node(
                    investigation_id=inv.id,
                    node_type=ExplorationNodeType.INTENT,
                    title=f"Pivot [{connector.name}] -> {entity.entity_type.value}:{entity.canonical_value}",
                    status=NodeStatus.COMPLETED,
                    priority=entity.pivot_quality_score,
                    hop_depth=hop_depth,
                    content={
                        "connector": connector.name,
                        "target_type": entity.entity_type.value,
                        "target_value": entity.canonical_value,
                        "rationale": planner_rationale,
                    },
                )

                # Mark explored BEFORE/ON attempt so failing/blocked calls don't infinite-loop
                self.store.mark_connector_explored(inv.id, entity.id, connector.name)
                connectors_attempted += 1

                try:
                    cached_res = None
                    if self.osint_cache is not None:
                        pol_dec = self.policy.check_connector_call(
                            tlp=inv.tlp_level,
                            pap=inv.pap_mode,
                            source_name=connector.name,
                            is_external=connector.is_external,
                            is_active=connector.is_active,
                            hitl_approval_token=hitl_approval_token,
                        )
                        if pol_dec.allowed:
                            cached_res = self.osint_cache.get(
                                connector.name, entity.entity_type, entity.canonical_value, tlp=inv.tlp_level
                            )
                    if cached_res is not None:
                        from .models import EvidenceReceipt

                        result = cached_res
                        receipt = EvidenceReceipt.mint(
                            investigation_id=inv.id,
                            source_name=result.source_name,
                            source_reliability=lookup_source_reliability(result.source_name),
                            query_ref=result.query_ref,
                            raw_payload=result.raw_payload,
                            tlp_level=inv.tlp_level,
                            root_origin_id=result.root_origin_id,
                            tainted_untrusted=result.tainted_untrusted,
                            prompt_injection_hit=result.prompt_injection_hit,
                        )
                        msg = "ok:cache_hit"
                    else:
                        result, receipt, msg = connector.execute_guarded(
                            investigation_id=inv.id,
                            entity_type=entity.entity_type,
                            value=entity.canonical_value,
                            tlp=inv.tlp_level,
                            pap=inv.pap_mode,
                            policy=self.policy,
                            hitl_approval_token=hitl_approval_token,
                        )
                        if result is not None and self.osint_cache is not None:
                            self.osint_cache.put(
                                connector.name,
                                entity.entity_type,
                                entity.canonical_value,
                                result,
                                tlp=inv.tlp_level,
                            )
                except Exception as exc:
                    safe_err = redact_error_secrets(str(exc))
                    connectors_failed += 1
                    worker_errors.append(
                        {
                            "connector": connector.name,
                            "target": entity.canonical_value,
                            "error": safe_err[:240],
                        }
                    )
                    self.store.append_audit(
                        event_type="worker_error",
                        actor=f"worker:{connector.name}",
                        payload={"target": entity.canonical_value, "error": safe_err},
                        investigation_id=inv.id,
                    )
                    intents_run += 1
                    dispatched = True
                    continue

                if result is None or receipt is None:
                    policy_blocks += 1
                    self.store.add_exploration_node(
                        investigation_id=inv.id,
                        node_type=ExplorationNodeType.CONSTRAINT,
                        title=f"Policy Gate Blocked: {connector.name}",
                        status=NodeStatus.BLOCKED,
                        hop_depth=hop_depth,
                        content={"connector": connector.name, "reason": msg},
                    )
                    self.store.append_audit(
                        event_type="policy_block",
                        actor="policy_gate",
                        payload={"connector": connector.name, "target": entity.canonical_value, "reason": msg},
                        investigation_id=inv.id,
                    )
                    intents_run += 1
                    dispatched = True
                    continue

                # Persist immutable SHA-256 receipt
                self.store.save_receipt(receipt)
                connectors_succeeded += 1
                assessment = grade_claim_from_receipts([receipt])

                fact_node = self.store.add_exploration_node(
                    investigation_id=inv.id,
                    node_type=ExplorationNodeType.FACT,
                    title=f"Findings [{connector.name}] for {entity.canonical_value}",
                    status=NodeStatus.COMPLETED,
                    hop_depth=hop_depth,
                    content={"facts": result.facts, "receipt_sha256": receipt.content_sha256},
                    admiralty_grade=assessment.admiralty_grade,
                    analytic_confidence=assessment.analytic_confidence.value,
                    evidence_receipt_id=receipt.id,
                )
                self.store.add_exploration_edge(inv.id, intent_node.id, fact_node.id, "yields")

                # Persist deterministically parsed entities & relationships anchored to receipt
                entity_cache: dict[tuple[EntityType, str], EntityRecord] = {
                    (entity.entity_type, entity.canonical_value): entity
                }
                next_hop = hop_depth + 1
                for etype, val, attrs in result.entities:
                    norm = normalize_entity_value(etype, val)
                    ev = self.hygiene.evaluate(etype, norm, attrs)
                    rec = self.store.upsert_entity(
                        entity_type=etype,
                        value=norm,
                        tlp_level=inv.tlp_level,
                        pivot_quality_score=ev.pivot_quality_score,
                        hygiene_status=ev.action,
                        hygiene_reason=ev.reason,
                        attributes=attrs,
                    )
                    entity_cache[(etype, norm)] = rec
                    anchor_hop = hop_depth if (etype == entity.entity_type and norm == entity.canonical_value) else next_hop
                    self.store.anchor_entity(inv.id, fact_node.id, rec.id, hop_depth=anchor_hop)

                for s_type, s_val, r_type, t_type, t_val, r_attrs in result.relationships:
                    s_norm = normalize_entity_value(s_type, s_val)
                    t_norm = normalize_entity_value(t_type, t_val)
                    s_rec = entity_cache.get((s_type, s_norm)) or self.store.upsert_entity(s_type, s_norm, inv.tlp_level)
                    t_rec = entity_cache.get((t_type, t_norm)) or self.store.upsert_entity(t_type, t_norm, inv.tlp_level)
                    self.store.add_relationship(
                        source_entity_id=s_rec.id,
                        target_entity_id=t_rec.id,
                        rel_type=r_type,
                        evidence_receipt_id=receipt.id,
                        confidence=80 if assessment.admiralty_grade[0] in ("A", "B") else 60,
                        admiralty_grade=assessment.admiralty_grade,
                        campaign_note=f"{inv.title} ({connector.name})",
                        attributes=r_attrs,
                    )

                self.store.append_audit(
                    event_type="worker_intent_completed",
                    actor=f"worker:{connector.name}",
                    payload={
                        "target": f"{entity.entity_type.value}:{entity.canonical_value}",
                        "receipt_id": receipt.id,
                        "receipt_sha256": receipt.content_sha256,
                        "entities_written": len(result.entities),
                        "rels_written": len(result.relationships),
                        "admiralty": assessment.admiralty_grade,
                    },
                    investigation_id=inv.id,
                )

                intents_run += 1
                dispatched = True

            if not dispatched:
                break

        if inv.status == "paused":
            final_status = "paused"
        elif connectors_attempted > 0 and connectors_succeeded == 0 and connectors_failed == connectors_attempted:
            final_status = "failed"
        elif intents_run >= inv.max_intents:
            final_status = "budget_exhausted"
        else:
            final_status = "completed"
        self.store.update_investigation_status(inv.id, final_status, intents_executed=intents_run)
        inv = self.store.get_investigation(inv.id)
        assert inv is not None

        # Cross-Campaign Silent Overlap Check
        overlaps = self.store.find_silent_overlaps(inv.id)
        for ov in overlaps:
            self.store.append_audit(
                event_type="silent_overlap_detected",
                actor="planner:institutional_memory",
                payload={
                    "entity": f"{ov.entity.entity_type.value}:{ov.entity.canonical_value}",
                    "overlapping_cases": ov.overlapping_titles,
                },
                investigation_id=inv.id,
            )

        # Count clean unexplored (entity, connector) pairs left in the active frontier
        rem_frontier = self.store.get_active_slam_frontier(inv.id, max_hops=inv.max_hops)
        unexplored_remaining = 0
        for rem_ent, _, rem_explored in rem_frontier:
            if rem_ent.hygiene_status != HygieneAction.ALLOW:
                continue
            rem_verdict = self.hygiene.evaluate(rem_ent.entity_type, rem_ent.canonical_value, rem_ent.attributes)
            if rem_verdict.action != HygieneAction.ALLOW:
                continue
            is_int = rem_verdict.category == "internal_rfc1918_asset"
            unexplored_remaining += sum(
                1
                for cname, c in self.connectors.items()
                if c.supports(rem_ent.entity_type) and cname not in rem_explored and (not is_int or not c.is_external)
            )

        chain_ok, _, _ = self.store.verify_audit_chain()
        return InvestigationSummary(
            investigation=inv,
            entities_count=len(self.store.get_investigation_entities(inv.id)),
            relationships_count=len(self.store.get_investigation_relationships(inv.id)),
            receipts_count=len(self.store.get_investigation_receipts(inv.id)),
            hygiene_interventions=hygiene_interventions,
            policy_blocks=policy_blocks,
            silent_overlaps=overlaps,
            audit_chain_valid=chain_ok,
            connectors_attempted=connectors_attempted,
            connectors_succeeded=connectors_succeeded,
            connectors_failed=connectors_failed,
            worker_errors=worker_errors,
            unexplored_remaining=unexplored_remaining,
        )

    def run_ach(
        self,
        investigation_id: str,
        hypotheses: list[ACHHypothesis],
        evidence_items: list[ACHEvidenceItem],
    ) -> ACHEvaluation:
        evaluation = self.ach_engine.evaluate(hypotheses, evidence_items)
        self.store.add_exploration_node(
            investigation_id=investigation_id,
            node_type=ExplorationNodeType.HYPOTHESIS,
            title=f"ACH Verdict: {evaluation.leading_hypothesis.code if evaluation.leading_hypothesis else 'NONE'}",
            status=NodeStatus.COMPLETED,
            content={
                "ranked": [(h.code, h.statement, score) for h, score in evaluation.ranked_hypotheses],
                "linchpins": [lp.explanation for lp in evaluation.linchpins],
                "low_diagnosticity_noise": evaluation.low_diagnosticity_noise,
                "margin": evaluation.margin_to_runner_up,
            },
        )
        self.store.append_audit(
            event_type="ach_evaluated",
            actor="worker:ach_devils_advocate",
            payload={
                "winner": evaluation.leading_hypothesis.code if evaluation.leading_hypothesis else None,
                "linchpin_count": len(evaluation.linchpins),
                "margin": evaluation.margin_to_runner_up,
            },
            investigation_id=investigation_id,
        )
        return evaluation
