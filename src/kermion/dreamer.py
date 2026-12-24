"""Tool-Free Background Dreamer Consolidation Reflector.

Inspired by ARTEX's `docs/dreamer-proposal.md`:
- Runs a bounded, strictly **tool-free** reflection pass over a completed or paused
  investigation's verified FactSheet, Dual-Graph entities, hygiene interventions, and
  unverified hunting leads.
- Produces at most `MAX_PROPOSALS = 6` structured `DreamerProposal` items (`candidate_fact`,
  `relation` (`supports|contradicts|duplicates|supersedes`), or `advice`).
- Every proposal carries `origin="dreamer"`, `status="candidate"`, exact `[F#]` source citations,
  and a verbatim excerpt from the underlying evidence.
- Persists strictly into an isolated `dreamer_batches` staging table — NEVER mutates the
  authoritative Threat Reality Graph (`entities`/`relationships`) without explicit analyst
  promotion (`promote_proposal`).
"""

from __future__ import annotations

from contextlib import nullcontext
from dataclasses import dataclass, field
import json
import re
import secrets
from typing import Any

from .hygiene import is_commercial_vps_asn
from .models import EntityType, EvidenceReceipt, ExplorationNodeType, HygieneAction, NodeStatus, TLPLevel, new_id, utcnow_iso
from .reporting.generator import compile_factsheet_from_store
from .storage import DualGraphStore


_DREAMER_ZERO_HIT_RE = re.compile(
    r"(?:returned\s+0\b|matched\s+0\b|0\s+pulse\(s\)|malicious=0,\s*suspicious=0|"
    r"not\s+currently\s+listed|has\s+no\s+(?:passive|indexed)\s+record|returned\s+HTTP\s+40[134])",
    re.I,
)


def _is_positive_corroborating_receipt(rec: EvidenceReceipt, fact_texts: list[str]) -> bool:
    """Return True only if a receipt represents an untainted, non-empty corroborating hit."""
    if rec.prompt_injection_hit:
        return False
    raw = rec.raw_payload if isinstance(rec.raw_payload, dict) else {}
    if raw.get("status") in (401, 403, 404):
        return False
    if raw.get("in_cisa_kev") is False:
        return False
    if str(raw.get("query_status", "")).lower() in ("no_result", "no_results", "hash_not_found"):
        return False
    if "pulse_count" in raw and int(raw.get("pulse_count") or 0) == 0 and int(raw.get("pdns_count") or 0) == 0:
        return False
    if "total" in raw and int(raw.get("total") or 0) == 0:
        return False
    if "url_count" in raw and int(raw.get("url_count") or 0) == 0:
        return False
    if "count" in raw and int(raw.get("count") or 0) == 0:
        return False
    stats = raw.get("stats")
    if (
        isinstance(stats, dict)
        and int(stats.get("malicious", 0) or 0) == 0
        and int(stats.get("suspicious", 0) or 0) == 0
    ):
        return False
    if fact_texts and all(_DREAMER_ZERO_HIT_RE.search(ft) for ft in fact_texts):
        return False
    return True


MAX_DREAMER_PROPOSALS = 6
VALID_PROPOSAL_KINDS = ("candidate_fact", "relation", "advice")
VALID_RELATION_KINDS = ("supports", "contradicts", "duplicates", "supersedes")

DREAMER_SCHEMA = """
CREATE TABLE IF NOT EXISTS dreamer_batches (
    id                  TEXT PRIMARY KEY,
    investigation_id    TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    mode                TEXT NOT NULL,
    origin              TEXT NOT NULL DEFAULT 'dreamer',
    prompt_nonce        TEXT NOT NULL,
    proposals_json      TEXT NOT NULL,
    created_at          TEXT NOT NULL
);
"""


@dataclass
class DreamerProposal:
    proposal_id: str
    kind: str  # candidate_fact | relation | advice
    summary: str
    source_fact_ids: list[str]
    verbatim_excerpt: str
    relation_type: str | None = None  # supports | contradicts | duplicates | supersedes
    origin: str = "dreamer"
    status: str = "candidate"  # candidate | promoted | rejected

    def to_dict(self) -> dict[str, Any]:
        return {
            "proposal_id": self.proposal_id,
            "kind": self.kind,
            "relation_type": self.relation_type,
            "summary": self.summary,
            "source_fact_ids": self.source_fact_ids,
            "verbatim_excerpt": self.verbatim_excerpt,
            "origin": self.origin,
            "status": self.status,
        }


@dataclass
class DreamerBatch:
    batch_id: str
    investigation_id: str
    mode: str  # deterministic_offline | llm_tool_free
    prompt_nonce: str
    proposals: list[DreamerProposal] = field(default_factory=list)
    created_at: str = field(default_factory=utcnow_iso)

    def to_dict(self) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "investigation_id": self.investigation_id,
            "mode": self.mode,
            "origin": "dreamer",
            "prompt_nonce": self.prompt_nonce,
            "proposal_count": len(self.proposals),
            "proposals": [p.to_dict() for p in self.proposals],
            "created_at": self.created_at,
        }


class DreamerReflector:
    """Strictly tool-free background consolidation engine writing candidate-only staging batches."""

    def __init__(self, store: DualGraphStore, llm_router: Any | None = None) -> None:
        self.store = store
        self.llm_router = llm_router
        lock = getattr(self.store, "_lock", nullcontext())
        if hasattr(self.store.conn, "executescript"):
            with lock:
                self.store.conn.executescript(DREAMER_SCHEMA)
                self.store.conn.commit()

    def reflect(
        self,
        investigation_id: str,
        *,
        use_llm: bool = False,
        max_proposals: int = MAX_DREAMER_PROPOSALS,
    ) -> DreamerBatch:
        """Run a tool-free consolidation pass and persist candidate proposals outside main graph tables."""
        inv = self.store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        cap = max(1, min(max_proposals, MAX_DREAMER_PROPOSALS))
        nonce = secrets.token_hex(8)
        overlaps = self.store.find_silent_overlaps(inv.id)
        fs = compile_factsheet_from_store(self.store, inv.id, overlaps=overlaps)

        proposals: list[DreamerProposal] = []
        mode = "deterministic_offline"

        if use_llm and self.llm_router is not None and fs.facts:
            llm_props = self._reflect_via_llm(inv.tlp_level, fs, nonce=nonce, cap=cap)
            if llm_props:
                proposals = llm_props
                mode = "llm_tool_free"

        if not proposals:
            proposals = self._reflect_deterministic(inv.id, fs, cap=cap)

        batch = DreamerBatch(
            batch_id=new_id(),
            investigation_id=inv.id,
            mode=mode,
            prompt_nonce=nonce,
            proposals=proposals[:cap],
        )
        self.store.conn.execute(
            """
            INSERT INTO dreamer_batches
                (id, investigation_id, mode, origin, prompt_nonce, proposals_json, created_at)
            VALUES (?, ?, ?, 'dreamer', ?, ?, ?)
            """,
            (
                batch.batch_id,
                batch.investigation_id,
                batch.mode,
                batch.prompt_nonce,
                json.dumps([p.to_dict() for p in batch.proposals], ensure_ascii=False),
                batch.created_at,
            ),
        )
        self.store.conn.commit()
        self.store.append_audit(
            event_type="dreamer_reflection_completed",
            actor="dreamer:tool_free_reflector",
            payload={
                "batch_id": batch.batch_id,
                "mode": batch.mode,
                "proposal_count": len(batch.proposals),
            },
            investigation_id=inv.id,
        )
        return batch

    def _reflect_deterministic(self, investigation_id: str, fs: Any, cap: int) -> list[DreamerProposal]:
        proposals: list[DreamerProposal] = []
        fact_by_id = {f.id: f for f in fs.facts}
        receipts = self.store.get_investigation_receipts(investigation_id)
        entities = self.store.get_investigation_entities(investigation_id)
        lineage = self.store.get_entity_fact_lineage(investigation_id)
        fact_nodes = self.store.get_exploration_nodes(investigation_id, ExplorationNodeType.FACT)
        receipt_by_id = {r.id: r for r in receipts}
        node_to_receipt_id: dict[str, str] = {
            fn.id: fn.evidence_receipt_id for fn in fact_nodes if fn.evidence_receipt_id
        }
        facts_by_receipt_sha: dict[str, list[Any]] = {}
        for f in fs.facts:
            if f.receipt_sha256:
                facts_by_receipt_sha.setdefault(f.receipt_sha256, []).append(f)

        def _entity_receipt_ids(ent_id: str) -> list[str]:
            lin = lineage.get(ent_id, {})
            rids: list[str] = list(lin.get("receipt_ids", []))
            for nid in lin.get("node_ids", []):
                rid = node_to_receipt_id.get(nid)
                if rid and rid not in rids:
                    rids.append(rid)
            return rids

        # 1. Cross-source independent corroboration (`supports`)
        # Exclude 0-hit / negative receipts and NEVER propose multi-tenant commercial VPS ASNs for IOC promotion!
        for ent in entities:
            if len(proposals) >= cap:
                break
            if ent.hygiene_status != HygieneAction.ALLOW:
                continue
            if ent.entity_type == EntityType.ASN and is_commercial_vps_asn(
                asn=ent.canonical_value,
                org=str(ent.attributes.get("org", "") or ent.attributes.get("as_owner", "")),
            ):
                continue
            if ent.entity_type == EntityType.CPE:
                continue
            rec_ids = _entity_receipt_ids(ent.id)
            pos_providers: set[str] = set()
            pos_fids: list[str] = []
            for rid in rec_ids:
                rec = receipt_by_id.get(rid)
                if not rec:
                    continue
                rec_facts = facts_by_receipt_sha.get(rec.content_sha256, [])
                if _is_positive_corroborating_receipt(rec, [rf.text for rf in rec_facts]):
                    # Count distinct provider families (not distinct otx:<val> queries from the same C3 source!)
                    provider_key = (rec.source_name or rec.root_origin_id.split(":", 1)[0]).strip().lower()
                    pos_providers.add(provider_key)
                    for rf in rec_facts:
                        if rf.id not in pos_fids:
                            pos_fids.append(rf.id)
            if len(pos_providers) >= 2:
                fids = pos_fids[:2] or [f.id for f in fs.facts if ent.canonical_value.lower() in f.text.lower()][:2]
                excerpt = fact_by_id[fids[0]].text[:160] if fids and fids[0] in fact_by_id else ent.canonical_value
                target_label = "corroborated infrastructure context" if ent.entity_type == EntityType.ASN else "high-confidence IOC promotion"
                proposals.append(
                    DreamerProposal(
                        proposal_id=new_id()[:12],
                        kind="relation",
                        relation_type="supports",
                        summary=(
                            f"Entity '{ent.canonical_value}' ({ent.entity_type.value}) is corroborated across "
                            f"{len(pos_providers)} independent positive providers ({', '.join(sorted(pos_providers)[:4])}); "
                            f"candidate for {target_label}."
                        ),
                        source_fact_ids=fids,
                        verbatim_excerpt=excerpt,
                    )
                )

        # 2. Contradiction / Hygiene tension (`contradicts`)
        for ent in entities:
            if len(proposals) >= cap:
                break
            if ent.hygiene_status in (HygieneAction.BLOCK, HygieneAction.REROUTE):
                hyg_facts = [f for f in fs.facts if f.source_name == "pivot_hygiene" and ent.canonical_value.lower() in f.text.lower()]
                if hyg_facts:
                    fids = [hyg_facts[0].id]
                    excerpt = hyg_facts[0].text[:160]
                else:
                    # Match by direct mention OR exact anchored FACT/relationship lineage (never blindly attach unrelated [F1]!)
                    mentioned = [f.id for f in fs.facts if ent.canonical_value.lower() in f.text.lower()][:2]
                    if not mentioned:
                        for rid in _entity_receipt_ids(ent.id):
                            rec = receipt_by_id.get(rid)
                            if rec:
                                for rf in facts_by_receipt_sha.get(rec.content_sha256, []):
                                    if rf.id not in mentioned:
                                        mentioned.append(rf.id)
                    fids = mentioned[:2]
                    excerpt = (ent.hygiene_reason or ent.canonical_value)[:160]
                proposals.append(
                    DreamerProposal(
                        proposal_id=new_id()[:12],
                        kind="relation",
                        relation_type="contradicts",
                        summary=(
                            f"Candidate exclusion: '{ent.canonical_value}' triggered Pivot Hygiene "
                            f"{ent.hygiene_status.value.upper()} ({ent.hygiene_reason or 'noise trap'}); "
                            "verify no attribution claim depends on this shared infrastructure."
                        ),
                        source_fact_ids=fids,
                        verbatim_excerpt=excerpt,
                    )
                )

        # 3. Unverified Hunting Leads triage advice (`advice`)
        if fs.hunting_leads and len(proposals) < cap:
            lead = fs.hunting_leads[0]
            fids = list(lead.fact_ids[:2]) or ([fs.facts[0].id] if fs.facts else [])
            excerpt = fact_by_id[fids[0]].text[:160] if fids and fids[0] in fact_by_id else lead.display_value
            proposals.append(
                DreamerProposal(
                    proposal_id=new_id()[:12],
                    kind="advice",
                    summary=(
                        f"{len(fs.hunting_leads)} unverified hunting lead(s) (starting with '{lead.display_value}') "
                        "await secondary corroboration (TLS cert serial, favicon hash, or passive DNS) before SOC blocklisting."
                    ),
                    source_fact_ids=fids,
                    verbatim_excerpt=excerpt,
                )
            )

        # 4. Prompt-injection tainted receipt advisory (`advice`)
        for rec in receipts:
            if len(proposals) >= cap:
                break
            if rec.prompt_injection_hit:
                fids = [f.id for f in fs.facts if f.source_name == rec.source_name][:2] or (
                    [fs.facts[0].id] if fs.facts else []
                )
                excerpt = fact_by_id[fids[0]].text[:160] if fids and fids[0] in fact_by_id else rec.query_ref[:160]
                proposals.append(
                    DreamerProposal(
                        proposal_id=new_id()[:12],
                        kind="advice",
                        summary=(
                            f"Receipt '{rec.id[:8]}' from '{rec.source_name}' triggered prompt-injection quarantine; "
                            "require clean out-of-band corroboration before accepting claims derived solely from this artifact."
                        ),
                        source_fact_ids=fids,
                        verbatim_excerpt=excerpt,
                    )
                )

        # 5. Cross-campaign Silent Overlap candidate fact (`candidate_fact`)
        for ov_note in fs.silent_overlaps:
            if len(proposals) >= cap:
                break
            ov_str = (
                f"{ov_note.get('entity')} (quality {ov_note.get('score')}) <-> {', '.join(ov_note.get('cases') or [])}"
                if isinstance(ov_note, dict)
                else str(ov_note)
            )
            fids = [f.id for f in fs.facts if f.source_name in ("kermion_institutional_memory", "institutional_memory")][:1] or (
                [fs.facts[0].id] if fs.facts else []
            )
            proposals.append(
                DreamerProposal(
                    proposal_id=new_id()[:12],
                    kind="candidate_fact",
                    summary=f"Cross-campaign cluster review recommended: {ov_str}",
                    source_fact_ids=fids,
                    verbatim_excerpt=ov_str[:160],
                )
            )

        # 6. Single-origin confidence gap advice (`advice`)
        unique_roots = {r.root_origin_id for r in receipts}
        if len(unique_roots) == 1 and fs.facts and len(proposals) < cap:
            proposals.append(
                DreamerProposal(
                    proposal_id=new_id()[:12],
                    kind="advice",
                    summary=(
                        "All current findings trace back to a single root origin; add at least one independent "
                        "passive source (e.g., crt.sh, RDAP, InternetDB, or OTX) to unlock Moderate/High Admiralty confidence."
                    ),
                    source_fact_ids=[fs.facts[0].id],
                    verbatim_excerpt=fs.facts[0].text[:160],
                )
            )

        return proposals[:cap]

    def _reflect_via_llm(
        self,
        tlp: TLPLevel,
        fs: Any,
        *,
        nonce: str,
        cap: int,
    ) -> list[DreamerProposal]:
        valid_fids = {f.id: f.text for f in fs.facts}
        snapshot_lines = [f"[{f.id}] ({f.source_name}, {f.admiralty_grade}): {f.text}" for f in fs.facts[:40]]
        user_prompt = (
            f"[DREAMER_SNAPSHOT_START nonce={nonce} — READ-ONLY EVIDENCE SNAPSHOT, NO TOOLS AVAILABLE]\n"
            + "\n".join(snapshot_lines)
            + f"\n[DREAMER_SNAPSHOT_END nonce={nonce}]\n\n"
            f"Return STRICT JSON with key 'proposals' containing at most {cap} candidate consolidation proposals.\n"
            "Each item MUST have: kind ('candidate_fact'|'relation'|'advice'), "
            "relation_type ('supports'|'contradicts'|'duplicates'|'supersedes'|null), "
            "summary (string), source_fact_ids (list of valid [F#] IDs without brackets), verbatim_excerpt (string)."
        )
        sys_prompt = (
            "You are Kermion's tool-free Dreamer consolidation reflector. "
            "Produce strictly grounded candidate proposals citing only provided fact IDs. Never invent IOCs or facts."
        )
        try:
            data, _ = self.llm_router.complete_json(
                system_prompt=sys_prompt,
                user_prompt=user_prompt,
                required_keys=["proposals"],
                tlp=tlp,
                role="fast",
            )
        except Exception:
            return []

        raw_props = data.get("proposals")
        if not isinstance(raw_props, list):
            return []

        cleaned: list[DreamerProposal] = []
        for item in raw_props[:cap]:
            if not isinstance(item, dict):
                continue
            kind = str(item.get("kind", "advice")).strip().lower()
            if kind not in VALID_PROPOSAL_KINDS:
                kind = "advice"
            rel_t = item.get("relation_type")
            if rel_t is not None:
                rel_t = str(rel_t).strip().lower()
                if rel_t not in VALID_RELATION_KINDS:
                    rel_t = None
            raw_fids = [str(x).strip("[] ") for x in (item.get("source_fact_ids") or [])]
            verified_fids = [fid for fid in raw_fids if fid in valid_fids]
            if not verified_fids:
                continue  # Hard grounding gate: drop ungrounded LLM proposals!
            summary = str(item.get("summary", "")).strip()
            if not summary:
                continue
            excerpt = str(item.get("verbatim_excerpt", "")).strip() or valid_fids[verified_fids[0]][:160]
            cleaned.append(
                DreamerProposal(
                    proposal_id=new_id()[:12],
                    kind=kind,
                    relation_type=rel_t,
                    summary=summary[:300],
                    source_fact_ids=verified_fids,
                    verbatim_excerpt=excerpt[:180],
                )
            )
        return cleaned

    def list_batches(self, investigation_id: str) -> list[DreamerBatch]:
        rows = self.store.conn.execute(
            "SELECT * FROM dreamer_batches WHERE investigation_id = ? ORDER BY created_at DESC",
            (investigation_id,),
        ).fetchall()
        batches: list[DreamerBatch] = []
        for r in rows:
            raw_list = json.loads(r["proposals_json"])
            props = [
                DreamerProposal(
                    proposal_id=p["proposal_id"],
                    kind=p["kind"],
                    relation_type=p.get("relation_type"),
                    summary=p["summary"],
                    source_fact_ids=list(p.get("source_fact_ids", [])),
                    verbatim_excerpt=p.get("verbatim_excerpt", ""),
                    origin=p.get("origin", "dreamer"),
                    status=p.get("status", "candidate"),
                )
                for p in raw_list
            ]
            batches.append(
                DreamerBatch(
                    batch_id=r["id"],
                    investigation_id=r["investigation_id"],
                    mode=r["mode"],
                    prompt_nonce=r["prompt_nonce"],
                    proposals=props,
                    created_at=r["created_at"],
                )
            )
        return batches

    def promote_proposal(
        self,
        batch_id: str,
        proposal_id: str,
        *,
        status: str = "promoted",
        analyst: str = "analyst_hitl",
        materialize_claim: bool = False,
    ) -> bool:
        """Explicit human-in-the-loop promotion or rejection of a Dreamer candidate proposal."""
        if status not in ("promoted", "rejected"):
            raise ValueError("Status must be 'promoted' or 'rejected'.")
        lock = getattr(self.store, "_lock", nullcontext())
        with lock:
            row = self.store.conn.execute(
                "SELECT investigation_id, proposals_json FROM dreamer_batches WHERE id = ?",
                (batch_id,),
            ).fetchone()
            if not row:
                return False
            props = json.loads(row["proposals_json"])
            updated = False
            matched_prop: dict[str, Any] | None = None
            for p in props:
                if p.get("proposal_id") == proposal_id:
                    p["status"] = status
                    p["reviewed_by"] = analyst
                    matched_prop = p
                    updated = True
                    break
            if not updated:
                return False
            self.store.conn.execute(
                "UPDATE dreamer_batches SET proposals_json = ? WHERE id = ?",
                (json.dumps(props, ensure_ascii=False), batch_id),
            )
            self.store.conn.commit()
            claim_node_id: str | None = None
            if status == "promoted" and materialize_claim and matched_prop is not None:
                claim_node = self.store.add_exploration_node(
                    investigation_id=row["investigation_id"],
                    node_type=ExplorationNodeType.CLAIM,
                    title=f"Promoted Dreamer Proposal ({matched_prop.get('kind', 'advice')})",
                    status=NodeStatus.COMPLETED,
                    priority=85,
                    content={
                        "origin": "dreamer_promoted",
                        "batch_id": batch_id,
                        "proposal_id": proposal_id,
                        "summary": matched_prop.get("summary", ""),
                        "source_fact_ids": list(matched_prop.get("source_fact_ids") or []),
                        "promoted_by": analyst,
                    },
                )
                claim_node_id = claim_node.id
            self.store.append_audit(
                event_type=f"dreamer_proposal_{status}",
                actor=analyst,
                payload={
                    "batch_id": batch_id,
                    "proposal_id": proposal_id,
                    "claim_node_id": claim_node_id,
                },
                investigation_id=row["investigation_id"],
            )
            return True
