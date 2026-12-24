"""PostgreSQL 16 Dual-Graph Storage Adapter (`psycopg` v3) — Full Parity with SQLite `DualGraphStore`.

Implements 100% of `DualGraphStore`'s public Dual-Graph, Active-SLAM frontier,
lineage, Silent Overlap, and SHA-256 hash-chained audit ledger contract against
PostgreSQL 16 (`sql/schema_postgres.sql`), leveraging native `JSONB`, `UUID`,
`TIMESTAMPTZ`, and `CIDR` GiST index lookups.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import threading
from typing import Any

from .models import (
    EntityRecord,
    EntityType,
    EvidenceReceipt,
    ExplorationNode,
    ExplorationNodeType,
    HygieneAction,
    Investigation,
    NodeStatus,
    PAPMode,
    RelationshipRecord,
    RelationshipType,
    TLPLevel,
    new_id,
    normalize_entity_value,
    utcnow_iso,
)
from .storage import DualGraphStore, GENESIS_HASH, SilentOverlap


SCHEMA_SQL_PATH = Path(__file__).resolve().parent.parent.parent / "sql" / "schema_postgres.sql"


def _as_json_obj(val: Any) -> Any:
    if isinstance(val, (dict, list)):
        return val
    if isinstance(val, str):
        return json.loads(val)
    return {}


def open_dual_graph_store(uri_or_path: str | Path = ":memory:") -> DualGraphStore | "PostgresDualGraphStore":
    """Open either PostgreSQL 16 (`postgresql://` / `postgres://`) or local SQLite DualGraphStore."""
    raw = str(uri_or_path).strip()
    if raw.startswith(("postgresql://", "postgres://")):
        return PostgresDualGraphStore(dsn=raw)
    return DualGraphStore(raw)


class PostgresDualGraphStore:
    """Production PostgreSQL 16 Dual-Graph backend with full `DualGraphStore` contract parity."""

    def __init__(
        self,
        dsn: str = "",
        auto_migrate: bool = True,
        conn: Any | None = None,
    ) -> None:
        self.dsn = dsn
        self._lock = threading.RLock()
        if conn is not None:
            self.conn = conn
        else:
            try:
                import psycopg  # type: ignore
                from psycopg.rows import dict_row  # type: ignore
            except ImportError as exc:
                raise RuntimeError(
                    "PostgreSQL backend requires optional dependency: `pip install 'psycopg[binary]>=3.2'`."
                ) from exc
            self.conn = psycopg.connect(dsn, row_factory=dict_row, autocommit=False)
            if auto_migrate and SCHEMA_SQL_PATH.exists():
                self.apply_migrations()

    def apply_migrations(self) -> None:
        sql = SCHEMA_SQL_PATH.read_text(encoding="utf-8")
        with self.conn.cursor() as cur:
            cur.execute(sql)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # ------------------------------------------------------------------
    # Investigations
    # ------------------------------------------------------------------
    def create_investigation(
        self,
        title: str,
        objective: str,
        seed_type: EntityType,
        seed_value: str,
        tlp_level: TLPLevel = TLPLevel.CLEAR,
        pap_mode: PAPMode = PAPMode.PASSIVE_ONLY,
        max_hops: int = 2,
        max_intents: int = 40,
    ) -> Investigation:
        norm_seed = normalize_entity_value(seed_type, seed_value)
        inv_id = new_id()
        now = utcnow_iso()
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO investigations
                    (id, title, objective, seed_type, seed_value, tlp_level, pap_mode,
                     status, max_hops, max_intents, intents_executed, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, 'running', %s, %s, 0, %s, %s)
                RETURNING id::text, created_at::text, updated_at::text
                """,
                (
                    inv_id,
                    title,
                    objective,
                    seed_type.value,
                    norm_seed,
                    tlp_level.value,
                    pap_mode.value,
                    max_hops,
                    max_intents,
                    now,
                    now,
                ),
            )
            row = cur.fetchone()
        self.conn.commit()
        inv = Investigation(
            id=str(row["id"]) if row else inv_id,
            title=title,
            objective=objective,
            seed_type=seed_type,
            seed_value=norm_seed,
            tlp_level=tlp_level,
            pap_mode=pap_mode,
            status="running",
            max_hops=max_hops,
            max_intents=max_intents,
            intents_executed=0,
            created_at=str(row["created_at"]) if row else now,
            updated_at=str(row["updated_at"]) if row else now,
        )
        self.append_audit(
            event_type="investigation_created",
            actor="main_coordinator",
            payload={"title": inv.title, "seed": f"{inv.seed_type.value}:{inv.seed_value}", "tlp": inv.tlp_level.value},
            investigation_id=inv.id,
        )
        return inv

    def get_investigation(self, investigation_id: str) -> Investigation | None:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text, title, objective, seed_type, seed_value, tlp_level, pap_mode,
                       status, max_hops, max_intents, intents_executed,
                       created_at::text, updated_at::text
                FROM investigations
                WHERE id = %s
                """,
                (investigation_id,),
            )
            row = cur.fetchone()
        if not row:
            return None
        return Investigation(
            id=str(row["id"]),
            title=str(row["title"]),
            objective=str(row["objective"]),
            seed_type=EntityType(row["seed_type"]),
            seed_value=str(row["seed_value"]),
            tlp_level=TLPLevel(row["tlp_level"]),
            pap_mode=PAPMode(row["pap_mode"]),
            status=str(row["status"]),
            max_hops=int(row["max_hops"]),
            max_intents=int(row["max_intents"]),
            intents_executed=int(row["intents_executed"]),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    def update_investigation_status(
        self,
        investigation_id: str,
        status: str,
        intents_executed: int | None = None,
    ) -> None:
        now = utcnow_iso()
        with self.conn.cursor() as cur:
            if intents_executed is not None:
                cur.execute(
                    "UPDATE investigations SET status = %s, intents_executed = %s, updated_at = %s WHERE id = %s",
                    (status, intents_executed, now, investigation_id),
                )
            else:
                cur.execute(
                    "UPDATE investigations SET status = %s, updated_at = %s WHERE id = %s",
                    (status, now, investigation_id),
                )
        self.conn.commit()

    # ------------------------------------------------------------------
    # Threat Reality Graph (Global Entities & Provenance-Bound Edges)
    # ------------------------------------------------------------------
    def _row_to_entity(self, row: dict[str, Any]) -> EntityRecord:
        return EntityRecord(
            id=str(row["id"]),
            entity_type=EntityType(row["entity_type"]),
            canonical_value=str(row["canonical_value"]),
            display_label=str(row["display_label"]),
            tlp_level=TLPLevel(row["tlp_level"]),
            pivot_quality_score=int(row["pivot_quality_score"]),
            hygiene_status=HygieneAction(row["hygiene_status"]),
            hygiene_reason=row.get("hygiene_reason"),
            attributes=dict(_as_json_obj(row.get("attributes")) or {}),
            valid_from=str(row["valid_from"]),
            valid_to=str(row["valid_to"]) if row.get("valid_to") is not None else None,
            first_observed_at=str(row["first_observed_at"]),
            last_observed_at=str(row["last_observed_at"]),
        )

    def upsert_entity(
        self,
        entity_type: EntityType,
        value: str,
        tlp_level: TLPLevel = TLPLevel.CLEAR,
        pivot_quality_score: int = 100,
        hygiene_status: HygieneAction = HygieneAction.ALLOW,
        hygiene_reason: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> EntityRecord:
        norm = normalize_entity_value(entity_type, value)
        attrs = attributes or {}
        now = utcnow_iso()
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO entities
                    (id, entity_type, canonical_value, display_label, tlp_level,
                     pivot_quality_score, hygiene_status, hygiene_reason, attributes,
                     valid_from, first_observed_at, last_observed_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s)
                ON CONFLICT (entity_type, canonical_value) DO UPDATE SET
                    pivot_quality_score = EXCLUDED.pivot_quality_score,
                    hygiene_status = EXCLUDED.hygiene_status,
                    hygiene_reason = COALESCE(EXCLUDED.hygiene_reason, entities.hygiene_reason),
                    attributes = (entities.attributes || EXCLUDED.attributes)
                        || CASE
                            WHEN (entities.attributes->>'corroborated') = 'true'
                            THEN '{"corroborated": true}'::jsonb
                            ELSE '{}'::jsonb
                           END
                        || CASE
                            WHEN entities.attributes->>'entity_disposition' = 'confirmed_ioc'
                             AND EXCLUDED.attributes->>'entity_disposition' = 'hunting_lead'
                            THEN '{"entity_disposition": "confirmed_ioc"}'::jsonb
                            ELSE '{}'::jsonb
                           END,
                    last_observed_at = EXCLUDED.last_observed_at
                RETURNING id::text, entity_type, canonical_value, display_label, tlp_level,
                          pivot_quality_score, hygiene_status, hygiene_reason, attributes,
                          valid_from::text, valid_to::text, first_observed_at::text, last_observed_at::text
                """,
                (
                    new_id(),
                    entity_type.value,
                    norm,
                    norm,
                    tlp_level.value,
                    pivot_quality_score,
                    hygiene_status.value,
                    hygiene_reason,
                    json.dumps(attrs, sort_keys=True),
                    now,
                    now,
                    now,
                ),
            )
            row = cur.fetchone()
        self.conn.commit()
        return self._row_to_entity(row)

    def get_entity_by_value(self, entity_type: EntityType, value: str) -> EntityRecord | None:
        norm = normalize_entity_value(entity_type, value)
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text, entity_type, canonical_value, display_label, tlp_level,
                       pivot_quality_score, hygiene_status, hygiene_reason, attributes,
                       valid_from::text, valid_to::text, first_observed_at::text, last_observed_at::text
                FROM entities
                WHERE entity_type = %s AND canonical_value = %s
                """,
                (entity_type.value, norm),
            )
            row = cur.fetchone()
        return self._row_to_entity(row) if row else None

    def record_entity_sighting(
        self,
        entity_id: str,
        sighting_type: str = "positive",
        source_name: str = "analyst",
        investigation_id: str | None = None,
        confidence: int = 80,
        note: str | None = None,
        observed_at: str | None = None,
    ) -> dict[str, Any]:
        sid = new_id()
        now = utcnow_iso()
        obs = observed_at or now
        stype = str(sighting_type or "positive").strip().lower()
        conf = max(0, min(100, int(confidence)))
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO entity_sightings
                    (id, entity_id, investigation_id, sighting_type, source_name, confidence, note, observed_at, recorded_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (sid, entity_id, investigation_id, stype, source_name, conf, note, obs, now),
            )
        self.conn.commit()
        self.append_audit(
            event_type="entity_sighting_recorded",
            actor=source_name,
            payload={
                "sighting_id": sid,
                "entity_id": entity_id,
                "sighting_type": stype,
                "confidence": conf,
                "observed_at": obs,
                "note": note or "",
            },
            investigation_id=investigation_id,
        )
        return {
            "id": sid,
            "entity_id": entity_id,
            "investigation_id": investigation_id,
            "sighting_type": stype,
            "source_name": source_name,
            "confidence": conf,
            "note": note,
            "observed_at": obs,
            "recorded_at": now,
        }

    def get_entity_sightings(self, entity_id: str) -> list[dict[str, Any]]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text, entity_id::text, investigation_id::text, sighting_type,
                       source_name, confidence, note, observed_at::text, recorded_at::text
                FROM entity_sightings
                WHERE entity_id = %s
                ORDER BY observed_at ASC, recorded_at ASC
                """,
                (entity_id,),
            )
            rows = cur.fetchall()
        return [
            {
                "id": str(r["id"]),
                "entity_id": str(r["entity_id"]),
                "investigation_id": str(r["investigation_id"]) if r.get("investigation_id") else None,
                "sighting_type": str(r["sighting_type"]),
                "source_name": str(r["source_name"]),
                "confidence": int(r["confidence"]),
                "note": r.get("note"),
                "observed_at": str(r["observed_at"]),
                "recorded_at": str(r["recorded_at"]),
            }
            for r in rows
        ]

    def get_investigation_sightings(self, investigation_id: str) -> dict[str, list[dict[str, Any]]]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT DISTINCT s.id::text, s.entity_id::text, s.investigation_id::text,
                                s.sighting_type, s.source_name, s.confidence, s.note,
                                s.observed_at::text, s.recorded_at::text
                FROM entity_sightings s
                JOIN investigation_anchors a ON a.entity_id = s.entity_id
                WHERE a.investigation_id = %s
                ORDER BY s.observed_at ASC, s.recorded_at ASC
                """,
                (investigation_id,),
            )
            rows = cur.fetchall()
        grouped: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            eid = str(r["entity_id"])
            grouped.setdefault(eid, []).append(
                {
                    "id": str(r["id"]),
                    "entity_id": eid,
                    "investigation_id": str(r["investigation_id"]) if r.get("investigation_id") else None,
                    "sighting_type": str(r["sighting_type"]),
                    "source_name": str(r["source_name"]),
                    "confidence": int(r["confidence"]),
                    "note": r.get("note"),
                    "observed_at": str(r["observed_at"]),
                    "recorded_at": str(r["recorded_at"]),
                }
            )
        return grouped

    # ------------------------------------------------------------------
    # UNC Intrusion-Set Cluster Lifecycle (CF-087 — Full SQLite Parity)
    # ------------------------------------------------------------------
    def create_unc_cluster(
        self,
        cluster_code: str,
        summary: str = "",
        motivation: str = "Unknown",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        cid = new_id()
        now = utcnow_iso()
        code = cluster_code.strip().upper()
        meta = dict(metadata or {})
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO unc_clusters
                    (id, cluster_code, status, graduated_name, motivation, summary, metadata, created_at, updated_at)
                VALUES (%s, %s, 'active', NULL, %s, %s, %s::jsonb, %s, %s)
                """,
                (cid, code, motivation, summary, json.dumps(meta, sort_keys=True), now, now),
            )
        self.conn.commit()
        self.append_audit(
            event_type="unc_cluster_created",
            actor="cluster_lifecycle",
            payload={"cluster_id": cid, "cluster_code": code, "motivation": motivation},
        )
        return {
            "id": cid,
            "cluster_code": code,
            "status": "active",
            "graduated_name": None,
            "motivation": motivation,
            "summary": summary,
            "metadata": meta,
            "created_at": now,
            "updated_at": now,
        }

    def get_unc_cluster(self, cluster_id_or_code: str) -> dict[str, Any] | None:
        key = cluster_id_or_code.strip()
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text, cluster_code, status, graduated_name, motivation, summary,
                       metadata, created_at::text, updated_at::text
                FROM unc_clusters
                WHERE id::text = %s OR UPPER(cluster_code) = UPPER(%s)
                """,
                (key, key),
            )
            row = cur.fetchone()
        if not row:
            return None
        return {
            "id": str(row["id"]),
            "cluster_code": str(row["cluster_code"]),
            "status": str(row["status"]),
            "graduated_name": row.get("graduated_name"),
            "motivation": str(row["motivation"]),
            "summary": str(row["summary"]),
            "metadata": dict(_as_json_obj(row.get("metadata")) or {}),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_unc_clusters(self, status: str | None = None) -> list[dict[str, Any]]:
        with self.conn.cursor() as cur:
            if status:
                cur.execute(
                    """
                    SELECT id::text, cluster_code, status, graduated_name, motivation, summary,
                           metadata, created_at::text, updated_at::text
                    FROM unc_clusters WHERE status = %s ORDER BY created_at ASC
                    """,
                    (status,),
                )
            else:
                cur.execute(
                    """
                    SELECT id::text, cluster_code, status, graduated_name, motivation, summary,
                           metadata, created_at::text, updated_at::text
                    FROM unc_clusters ORDER BY created_at ASC
                    """
                )
            rows = cur.fetchall()
        return [
            {
                "id": str(r["id"]),
                "cluster_code": str(r["cluster_code"]),
                "status": str(r["status"]),
                "graduated_name": r.get("graduated_name"),
                "motivation": str(r["motivation"]),
                "summary": str(r["summary"]),
                "metadata": dict(_as_json_obj(r.get("metadata")) or {}),
                "created_at": str(r["created_at"]),
                "updated_at": str(r["updated_at"]),
            }
            for r in rows
        ]

    def attach_case_to_unc_cluster(
        self,
        cluster_id: str,
        investigation_id: str,
        rationale: str = "",
        attached_by: str = "analyst",
    ) -> dict[str, Any]:
        now = utcnow_iso()
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO unc_cluster_cases (cluster_id, investigation_id, attached_by, rationale, attached_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (cluster_id, investigation_id) DO UPDATE SET
                    attached_by = EXCLUDED.attached_by,
                    rationale = EXCLUDED.rationale,
                    attached_at = EXCLUDED.attached_at
                """,
                (cluster_id, investigation_id, attached_by, rationale, now),
            )
            cur.execute("UPDATE unc_clusters SET updated_at = %s WHERE id = %s", (now, cluster_id))
        self.conn.commit()
        return {
            "cluster_id": cluster_id,
            "investigation_id": investigation_id,
            "attached_by": attached_by,
            "rationale": rationale,
            "attached_at": now,
        }

    def detach_case_from_unc_cluster(self, cluster_id: str, investigation_id: str) -> None:
        with self.conn.cursor() as cur:
            cur.execute(
                "DELETE FROM unc_cluster_cases WHERE cluster_id = %s AND investigation_id = %s",
                (cluster_id, investigation_id),
            )
            cur.execute("UPDATE unc_clusters SET updated_at = %s WHERE id = %s", (utcnow_iso(), cluster_id))
        self.conn.commit()

    def get_unc_cluster_case_ids(self, cluster_id: str) -> list[str]:
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT investigation_id::text FROM unc_cluster_cases WHERE cluster_id = %s ORDER BY attached_at ASC",
                (cluster_id,),
            )
            rows = cur.fetchall()
        return [str(r["investigation_id"]) for r in rows]

    def update_unc_cluster_state(
        self,
        cluster_id: str,
        status: str,
        graduated_name: str | None = None,
        metadata_patch: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        existing = self.get_unc_cluster(cluster_id)
        if not existing:
            raise ValueError(f"UNC cluster '{cluster_id}' not found.")
        merged_meta = {**existing["metadata"], **(metadata_patch or {})}
        grad = graduated_name if graduated_name is not None else existing["graduated_name"]
        now = utcnow_iso()
        with self.conn.cursor() as cur:
            cur.execute(
                """
                UPDATE unc_clusters
                SET status = %s, graduated_name = %s, metadata = %s::jsonb, updated_at = %s
                WHERE id = %s
                """,
                (status, grad, json.dumps(merged_meta, sort_keys=True), now, existing["id"]),
            )
        self.conn.commit()
        updated = self.get_unc_cluster(existing["id"])
        assert updated is not None
        return updated

    def record_unc_transition(
        self,
        source_cluster_id: str,
        transition_type: str,
        rationale: str,
        actor: str = "analyst",
        target_cluster_id: str | None = None,
        overlap_score: float | None = None,
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        tid = new_id()
        now = utcnow_iso()
        det = dict(details or {})
        canonical = json.dumps(
            {
                "source_cluster_id": source_cluster_id,
                "target_cluster_id": target_cluster_id,
                "transition_type": transition_type,
                "actor": actor,
                "rationale": rationale,
                "overlap_score": overlap_score,
                "details": det,
                "created_at": now,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        ev_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO unc_cluster_transitions
                    (id, source_cluster_id, target_cluster_id, transition_type, actor,
                     rationale, overlap_score, evidence_sha256, details, created_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                """,
                (
                    tid,
                    source_cluster_id,
                    target_cluster_id,
                    transition_type,
                    actor,
                    rationale,
                    overlap_score,
                    ev_sha,
                    json.dumps(det, sort_keys=True),
                    now,
                ),
            )
        self.conn.commit()
        self.append_audit(
            event_type=f"unc_cluster_{transition_type}",
            actor=actor,
            payload={
                "transition_id": tid,
                "source_cluster_id": source_cluster_id,
                "target_cluster_id": target_cluster_id,
                "overlap_score": overlap_score,
                "evidence_sha256": ev_sha,
                "rationale": rationale,
            },
        )
        return {
            "id": tid,
            "source_cluster_id": source_cluster_id,
            "target_cluster_id": target_cluster_id,
            "transition_type": transition_type,
            "actor": actor,
            "rationale": rationale,
            "overlap_score": overlap_score,
            "evidence_sha256": ev_sha,
            "details": det,
            "created_at": now,
        }

    def get_unc_transitions(self, cluster_id: str) -> list[dict[str, Any]]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text, source_cluster_id::text, target_cluster_id::text, transition_type,
                       actor, rationale, overlap_score, evidence_sha256, details, created_at::text
                FROM unc_cluster_transitions
                WHERE source_cluster_id = %s OR target_cluster_id = %s
                ORDER BY created_at ASC
                """,
                (cluster_id, cluster_id),
            )
            rows = cur.fetchall()
        return [
            {
                "id": str(r["id"]),
                "source_cluster_id": str(r["source_cluster_id"]),
                "target_cluster_id": str(r["target_cluster_id"]) if r.get("target_cluster_id") else None,
                "transition_type": str(r["transition_type"]),
                "actor": str(r["actor"]),
                "rationale": str(r["rationale"]),
                "overlap_score": float(r["overlap_score"]) if r.get("overlap_score") is not None else None,
                "evidence_sha256": str(r["evidence_sha256"]),
                "details": dict(_as_json_obj(r.get("details")) or {}),
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]

    def add_relationship(
        self,
        source_entity_id: str,
        target_entity_id: str,
        rel_type: RelationshipType,
        evidence_receipt_id: str,
        confidence: int = 75,
        admiralty_grade: str = "B2",
        campaign_note: str | None = None,
        attributes: dict[str, Any] | None = None,
    ) -> RelationshipRecord:
        rec = RelationshipRecord(
            id=new_id(),
            source_entity_id=source_entity_id,
            target_entity_id=target_entity_id,
            rel_type=rel_type,
            evidence_receipt_id=evidence_receipt_id,
            confidence=confidence,
            admiralty_grade=admiralty_grade,
            campaign_note=campaign_note,
            attributes=attributes or {},
        )
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO relationships
                    (id, source_entity_id, target_entity_id, rel_type, confidence,
                     admiralty_grade, evidence_receipt_id, campaign_note, attributes, observed_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                ON CONFLICT (source_entity_id, target_entity_id, rel_type, evidence_receipt_id) DO NOTHING
                """,
                (
                    rec.id,
                    rec.source_entity_id,
                    rec.target_entity_id,
                    rec.rel_type.value,
                    rec.confidence,
                    rec.admiralty_grade,
                    rec.evidence_receipt_id,
                    rec.campaign_note,
                    json.dumps(rec.attributes, sort_keys=True),
                    rec.observed_at,
                ),
            )
        self.conn.commit()
        return rec

    # ------------------------------------------------------------------
    # Evidence Receipts
    # ------------------------------------------------------------------
    def save_receipt(self, receipt: EvidenceReceipt) -> EvidenceReceipt:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO evidence_receipts
                    (id, investigation_id, source_name, source_reliability, root_origin_id,
                     query_ref, content_sha256, tlp_level, tainted_untrusted,
                     prompt_injection_hit, raw_payload, collected_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s)
                """,
                (
                    receipt.id,
                    receipt.investigation_id,
                    receipt.source_name,
                    receipt.source_reliability,
                    receipt.root_origin_id,
                    receipt.query_ref,
                    receipt.content_sha256,
                    receipt.tlp_level.value,
                    bool(receipt.tainted_untrusted),
                    bool(receipt.prompt_injection_hit),
                    json.dumps(receipt.raw_payload, sort_keys=True, ensure_ascii=False),
                    receipt.collected_at,
                ),
            )
        self.conn.commit()
        return receipt

    def get_investigation_receipts(
        self,
        investigation_id: str,
        include_retracted: bool = False,
    ) -> list[EvidenceReceipt]:
        with self.conn.cursor() as cur:
            if include_retracted:
                cur.execute(
                    """
                    SELECT id::text, investigation_id::text, source_name, source_reliability,
                           root_origin_id, query_ref, content_sha256, tlp_level,
                           tainted_untrusted, prompt_injection_hit, raw_payload, collected_at::text
                    FROM evidence_receipts
                    WHERE investigation_id = %s
                    ORDER BY collected_at ASC
                    """,
                    (investigation_id,),
                )
            else:
                cur.execute(
                    """
                    SELECT er.id::text, er.investigation_id::text, er.source_name, er.source_reliability,
                           er.root_origin_id, er.query_ref, er.content_sha256, er.tlp_level,
                           er.tainted_untrusted, er.prompt_injection_hit, er.raw_payload, er.collected_at::text
                    FROM evidence_receipts er
                    LEFT JOIN receipt_retractions rr ON rr.receipt_id = er.id
                    WHERE er.investigation_id = %s AND rr.receipt_id IS NULL
                    ORDER BY er.collected_at ASC
                    """,
                    (investigation_id,),
                )
            rows = cur.fetchall()
        return [
            EvidenceReceipt(
                id=str(r["id"]),
                investigation_id=str(r["investigation_id"]),
                source_name=str(r["source_name"]),
                source_reliability=str(r["source_reliability"]).strip(),
                root_origin_id=str(r["root_origin_id"]),
                query_ref=str(r["query_ref"]),
                content_sha256=str(r["content_sha256"]),
                raw_payload=_as_json_obj(r["raw_payload"]),
                tlp_level=TLPLevel(r["tlp_level"]),
                tainted_untrusted=bool(r["tainted_untrusted"]),
                prompt_injection_hit=bool(r["prompt_injection_hit"]),
                collected_at=str(r["collected_at"]),
            )
            for r in rows
        ]

    def retract_receipt(
        self,
        receipt_id: str,
        reason: str,
        retracted_by: str = "analyst",
    ) -> dict[str, Any] | None:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT id::text, investigation_id::text, source_name, content_sha256
                FROM evidence_receipts
                WHERE id::text = %s OR id::text LIKE %s
                LIMIT 1
                """,
                (receipt_id, f"{receipt_id}%"),
            )
            row = cur.fetchone()
            if not row:
                return None
            full_id = str(row["id"])
            inv_id = str(row["investigation_id"])
            now = utcnow_iso()
            cur.execute(
                """
                INSERT INTO receipt_retractions (receipt_id, investigation_id, reason, retracted_by, retracted_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (receipt_id) DO UPDATE SET
                    reason = EXCLUDED.reason,
                    retracted_by = EXCLUDED.retracted_by,
                    retracted_at = EXCLUDED.retracted_at
                """,
                (full_id, inv_id, reason, retracted_by, now),
            )
        self.conn.commit()
        self.append_audit(
            event_type="evidence_receipt_retracted",
            actor=retracted_by,
            payload={
                "receipt_id": full_id,
                "source_name": str(row["source_name"]),
                "content_sha256": str(row["content_sha256"]),
                "reason": reason,
            },
            investigation_id=inv_id,
        )
        return {
            "receipt_id": full_id,
            "investigation_id": inv_id,
            "source_name": str(row["source_name"]),
            "content_sha256": str(row["content_sha256"]),
            "reason": reason,
            "retracted_by": retracted_by,
            "retracted_at": now,
        }

    def get_retracted_receipts(self, investigation_id: str) -> dict[str, dict[str, str]]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT receipt_id::text, reason, retracted_by, retracted_at::text
                FROM receipt_retractions
                WHERE investigation_id = %s
                """,
                (investigation_id,),
            )
            rows = cur.fetchall()
        return {
            str(r["receipt_id"]): {
                "reason": str(r["reason"]),
                "retracted_by": str(r["retracted_by"]),
                "retracted_at": str(r["retracted_at"]),
            }
            for r in rows
        }

    def register_sensitive_value(
        self,
        investigation_id: str,
        value: str,
        tlp_level: TLPLevel,
        source_name: str = "sidecar",
    ) -> None:
        clean = value.strip().lower()
        if len(clean) < 4:
            return
        rank = {"CLEAR": 0, "GREEN": 1, "AMBER": 2, "AMBER+STRICT": 3, "RED": 4}
        now = utcnow_iso()
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT tlp_level FROM tlp_sensitive_values WHERE investigation_id = %s AND normalized_value = %s",
                (investigation_id, clean),
            )
            existing = cur.fetchone()
            if existing and rank.get(str(existing["tlp_level"]), 0) >= rank.get(tlp_level.value, 0):
                return
            cur.execute(
                """
                INSERT INTO tlp_sensitive_values (investigation_id, normalized_value, tlp_level, source_name, recorded_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (investigation_id, normalized_value) DO UPDATE SET
                    tlp_level = EXCLUDED.tlp_level,
                    source_name = EXCLUDED.source_name,
                    recorded_at = EXCLUDED.recorded_at
                """,
                (investigation_id, clean, tlp_level.value, source_name, now),
            )
        self.conn.commit()

    def list_sensitive_values(
        self,
        investigation_id: str | None = None,
        include_global_red: bool = True,
    ) -> list[dict[str, str]]:
        with self.conn.cursor() as cur:
            if investigation_id and include_global_red:
                cur.execute(
                    """
                    SELECT investigation_id::text, normalized_value, tlp_level, source_name, recorded_at::text
                    FROM tlp_sensitive_values
                    WHERE investigation_id = %s OR tlp_level IN ('RED', 'AMBER+STRICT')
                    """,
                    (investigation_id,),
                )
            elif investigation_id:
                cur.execute(
                    """
                    SELECT investigation_id::text, normalized_value, tlp_level, source_name, recorded_at::text
                    FROM tlp_sensitive_values
                    WHERE investigation_id = %s
                    """,
                    (investigation_id,),
                )
            else:
                cur.execute(
                    "SELECT investigation_id::text, normalized_value, tlp_level, source_name, recorded_at::text FROM tlp_sensitive_values"
                )
            rows = cur.fetchall()
        return [
            {
                "investigation_id": str(r["investigation_id"]),
                "normalized_value": str(r["normalized_value"]),
                "tlp_level": str(r["tlp_level"]),
                "source_name": str(r["source_name"]),
                "recorded_at": str(r["recorded_at"]),
            }
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Exploration Graph & Anchors
    # ------------------------------------------------------------------
    def add_exploration_node(
        self,
        investigation_id: str,
        node_type: ExplorationNodeType,
        title: str,
        status: NodeStatus = NodeStatus.PENDING,
        priority: int = 50,
        hop_depth: int = 0,
        content: dict[str, Any] | None = None,
        admiralty_grade: str | None = None,
        icd203_likelihood: str | None = None,
        analytic_confidence: str | None = None,
        evidence_receipt_id: str | None = None,
    ) -> ExplorationNode:
        now = utcnow_iso()
        node = ExplorationNode(
            id=new_id(),
            investigation_id=investigation_id,
            node_type=node_type,
            title=title,
            status=status,
            priority=priority,
            hop_depth=hop_depth,
            content=content or {},
            admiralty_grade=admiralty_grade,
            icd203_likelihood=icd203_likelihood,
            analytic_confidence=analytic_confidence,
            evidence_receipt_id=evidence_receipt_id,
            created_at=now,
            updated_at=now,
        )
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO exploration_nodes
                    (id, investigation_id, node_type, status, priority, hop_depth, title,
                     content, admiralty_grade, icd203_likelihood, analytic_confidence,
                     evidence_receipt_id, created_at, updated_at)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s)
                """,
                (
                    node.id,
                    node.investigation_id,
                    node.node_type.value,
                    node.status.value,
                    node.priority,
                    node.hop_depth,
                    node.title,
                    json.dumps(node.content, sort_keys=True),
                    node.admiralty_grade,
                    node.icd203_likelihood,
                    node.analytic_confidence,
                    node.evidence_receipt_id,
                    node.created_at,
                    node.updated_at,
                ),
            )
        self.conn.commit()
        return node

    def add_exploration_edge(
        self,
        investigation_id: str,
        from_node_id: str,
        to_node_id: str,
        edge_type: str,
    ) -> None:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO exploration_edges (id, investigation_id, from_node_id, to_node_id, edge_type, created_at)
                VALUES (%s, %s, %s, %s, %s, %s)
                """,
                (new_id(), investigation_id, from_node_id, to_node_id, edge_type, utcnow_iso()),
            )
        self.conn.commit()

    def anchor_entity(
        self,
        investigation_id: str,
        exploration_node_id: str,
        entity_id: str,
        hop_depth: int = 0,
    ) -> None:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO investigation_anchors
                    (investigation_id, exploration_node_id, entity_id, hop_depth, explored_connectors, anchored_at)
                VALUES (%s, %s, %s, %s, '[]'::jsonb, %s)
                ON CONFLICT (exploration_node_id, entity_id) DO NOTHING
                """,
                (investigation_id, exploration_node_id, entity_id, hop_depth, utcnow_iso()),
            )
        self.conn.commit()

    def mark_connector_explored(
        self,
        investigation_id: str,
        entity_id: str,
        connector_name: str,
    ) -> None:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT exploration_node_id::text, explored_connectors
                FROM investigation_anchors
                WHERE investigation_id = %s AND entity_id = %s
                """,
                (investigation_id, entity_id),
            )
            rows = cur.fetchall()
            for row in rows:
                explored = set(_as_json_obj(row["explored_connectors"]) or [])
                explored.add(connector_name)
                cur.execute(
                    """
                    UPDATE investigation_anchors
                    SET explored_connectors = %s::jsonb
                    WHERE exploration_node_id = %s AND entity_id = %s
                    """,
                    (json.dumps(sorted(explored)), row["exploration_node_id"], entity_id),
                )
        self.conn.commit()

    def get_active_slam_frontier(
        self,
        investigation_id: str,
        max_hops: int,
    ) -> list[tuple[EntityRecord, int, set[str]]]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT e.id::text, e.entity_type, e.canonical_value, e.display_label,
                       e.tlp_level, e.pivot_quality_score, e.hygiene_status, e.hygiene_reason,
                       e.attributes, e.valid_from::text, e.valid_to::text,
                       e.first_observed_at::text, e.last_observed_at::text,
                       MIN(a.hop_depth) AS min_hop,
                       JSONB_AGG(a.explored_connectors) AS explored_blobs
                FROM entities e
                JOIN investigation_anchors a ON a.entity_id = e.id
                WHERE a.investigation_id = %s
                  AND a.hop_depth <= %s
                GROUP BY e.id
                ORDER BY min_hop ASC, e.pivot_quality_score DESC
                """,
                (investigation_id, max_hops),
            )
            rows = cur.fetchall()

        frontier: list[tuple[EntityRecord, int, set[str]]] = []
        for row in rows:
            explored: set[str] = set()
            blobs = _as_json_obj(row.get("explored_blobs")) or []
            for b in blobs:
                if isinstance(b, list):
                    explored.update(str(x) for x in b)
                elif isinstance(b, str):
                    explored.update(json.loads(b))
            frontier.append((self._row_to_entity(row), int(row["min_hop"]), explored))
        return frontier

    def get_investigation_entities(self, investigation_id: str) -> list[EntityRecord]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT DISTINCT e.id::text, e.entity_type, e.canonical_value, e.display_label,
                       e.tlp_level, e.pivot_quality_score, e.hygiene_status, e.hygiene_reason,
                       e.attributes, e.valid_from::text, e.valid_to::text,
                       e.first_observed_at::text, e.last_observed_at::text
                FROM entities e
                JOIN investigation_anchors a ON a.entity_id = e.id
                WHERE a.investigation_id = %s
                ORDER BY e.entity_type, e.canonical_value
                """,
                (investigation_id,),
            )
            rows = cur.fetchall()
        return [self._row_to_entity(r) for r in rows]

    def get_entity_fact_lineage(
        self,
        investigation_id: str,
    ) -> dict[str, dict[str, Any]]:
        lineage: dict[str, dict[str, Any]] = {}
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT entity_id::text, exploration_node_id::text, hop_depth
                FROM investigation_anchors
                WHERE investigation_id = %s
                ORDER BY hop_depth ASC, anchored_at ASC
                """,
                (investigation_id,),
            )
            for r in cur.fetchall():
                eid = str(r["entity_id"])
                entry = lineage.setdefault(eid, {"min_hop": int(r["hop_depth"]), "node_ids": [], "receipt_ids": []})
                entry["min_hop"] = min(entry["min_hop"], int(r["hop_depth"]))
                nid = str(r["exploration_node_id"])
                if nid not in entry["node_ids"]:
                    entry["node_ids"].append(nid)

            cur.execute(
                """
                SELECT r.source_entity_id::text, r.target_entity_id::text, r.evidence_receipt_id::text
                FROM relationships r
                JOIN evidence_receipts er ON er.id = r.evidence_receipt_id
                WHERE er.investigation_id = %s
                ORDER BY r.observed_at ASC
                """,
                (investigation_id,),
            )
            for r in cur.fetchall():
                rid = str(r["evidence_receipt_id"])
                for eid in (str(r["source_entity_id"]), str(r["target_entity_id"])):
                    if eid in lineage and rid not in lineage[eid]["receipt_ids"]:
                        lineage[eid]["receipt_ids"].append(rid)
        return lineage

    def get_investigation_relationships(
        self,
        investigation_id: str,
        include_retracted: bool = False,
    ) -> list[RelationshipRecord]:
        with self.conn.cursor() as cur:
            if include_retracted:
                cur.execute(
                    """
                    SELECT DISTINCT r.id::text, r.source_entity_id::text, r.target_entity_id::text,
                           r.rel_type, r.confidence, r.admiralty_grade, r.evidence_receipt_id::text,
                           r.campaign_note, r.attributes, r.observed_at::text
                    FROM relationships r
                    JOIN evidence_receipts er ON er.id = r.evidence_receipt_id
                    WHERE er.investigation_id = %s
                    ORDER BY r.observed_at ASC
                    """,
                    (investigation_id,),
                )
            else:
                cur.execute(
                    """
                    SELECT DISTINCT r.id::text, r.source_entity_id::text, r.target_entity_id::text,
                           r.rel_type, r.confidence, r.admiralty_grade, r.evidence_receipt_id::text,
                           r.campaign_note, r.attributes, r.observed_at::text
                    FROM relationships r
                    JOIN evidence_receipts er ON er.id = r.evidence_receipt_id
                    LEFT JOIN receipt_retractions rr ON rr.receipt_id = er.id
                    WHERE er.investigation_id = %s AND rr.receipt_id IS NULL
                    ORDER BY r.observed_at ASC
                    """,
                    (investigation_id,),
                )
            rows = cur.fetchall()
        return [
            RelationshipRecord(
                id=str(r["id"]),
                source_entity_id=str(r["source_entity_id"]),
                target_entity_id=str(r["target_entity_id"]),
                rel_type=RelationshipType(r["rel_type"]),
                evidence_receipt_id=str(r["evidence_receipt_id"]),
                confidence=int(r["confidence"]),
                admiralty_grade=str(r["admiralty_grade"]),
                campaign_note=r.get("campaign_note"),
                attributes=dict(_as_json_obj(r.get("attributes")) or {}),
                observed_at=str(r["observed_at"]),
            )
            for r in rows
        ]

    def get_exploration_nodes(
        self,
        investigation_id: str,
        node_type: ExplorationNodeType | None = None,
    ) -> list[ExplorationNode]:
        with self.conn.cursor() as cur:
            if node_type:
                cur.execute(
                    """
                    SELECT id::text, investigation_id::text, node_type, status, priority, hop_depth,
                           title, content, admiralty_grade, icd203_likelihood, analytic_confidence,
                           evidence_receipt_id::text, created_at::text, updated_at::text
                    FROM exploration_nodes
                    WHERE investigation_id = %s AND node_type = %s
                    ORDER BY created_at ASC
                    """,
                    (investigation_id, node_type.value),
                )
            else:
                cur.execute(
                    """
                    SELECT id::text, investigation_id::text, node_type, status, priority, hop_depth,
                           title, content, admiralty_grade, icd203_likelihood, analytic_confidence,
                           evidence_receipt_id::text, created_at::text, updated_at::text
                    FROM exploration_nodes
                    WHERE investigation_id = %s
                    ORDER BY created_at ASC
                    """,
                    (investigation_id,),
                )
            rows = cur.fetchall()
        return [
            ExplorationNode(
                id=str(r["id"]),
                investigation_id=str(r["investigation_id"]),
                node_type=ExplorationNodeType(r["node_type"]),
                title=str(r["title"]),
                status=NodeStatus(r["status"]),
                priority=int(r["priority"]),
                hop_depth=int(r["hop_depth"]),
                content=dict(_as_json_obj(r.get("content")) or {}),
                admiralty_grade=r.get("admiralty_grade"),
                icd203_likelihood=r.get("icd203_likelihood"),
                analytic_confidence=r.get("analytic_confidence"),
                evidence_receipt_id=str(r["evidence_receipt_id"]) if r.get("evidence_receipt_id") else None,
                created_at=str(r["created_at"]),
                updated_at=str(r["updated_at"]),
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Cross-Campaign Silent Overlaps & Fast GiST CIDR Lookup
    # ------------------------------------------------------------------
    def find_silent_overlaps(
        self,
        investigation_id: str,
        min_pivot_quality: int = 70,
    ) -> list[SilentOverlap]:
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT e.id::text, e.entity_type, e.canonical_value, e.display_label,
                       e.tlp_level, e.pivot_quality_score, e.hygiene_status, e.hygiene_reason,
                       e.attributes, e.valid_from::text, e.valid_to::text,
                       e.first_observed_at::text, e.last_observed_at::text,
                       ARRAY_AGG(DISTINCT other.investigation_id::text) AS other_inv_ids,
                       ARRAY_AGG(DISTINCT inv.title) AS other_titles
                FROM entities e
                JOIN investigation_anchors cur_a
                  ON cur_a.entity_id = e.id AND cur_a.investigation_id = %s
                JOIN investigation_anchors other
                  ON other.entity_id = e.id AND other.investigation_id != %s
                JOIN investigations inv
                  ON inv.id = other.investigation_id
                WHERE e.hygiene_status = 'allow'
                  AND e.pivot_quality_score >= %s
                GROUP BY e.id
                ORDER BY e.pivot_quality_score DESC
                """,
                (investigation_id, investigation_id, min_pivot_quality),
            )
            rows = cur.fetchall()
        return [
            SilentOverlap(
                entity=self._row_to_entity(row),
                current_investigation_id=investigation_id,
                overlapping_investigation_ids=list(row["other_inv_ids"] or []),
                overlapping_titles=list(row["other_titles"] or []),
            )
            for row in rows
        ]

    def lookup_hygiene_cidr(self, ip_str: str) -> dict[str, Any] | None:
        """Fast PostgreSQL `inet <<= cidr` GiST lookup against `pivot_hygiene_cidrs`."""
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT network::text, category, action, source_list FROM pivot_hygiene_cidrs WHERE %s::inet <<= network LIMIT 1",
                (ip_str,),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------
    # Tamper-Evident SHA-256 Hash-Chained Audit Ledger
    # ------------------------------------------------------------------
    def append_audit(
        self,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        investigation_id: str | None = None,
    ) -> str:
        with self._lock:
            with self.conn.cursor() as cur:
                # Serialize concurrent multi-worker / multi-analyst writes for hash-chain linearizability
                cur.execute("SELECT pg_advisory_xact_lock(75432109)")
                cur.execute("SELECT entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1")
                last = cur.fetchone()
                prev_hash = str(last["entry_hash"]) if last else GENESIS_HASH
                recorded_at = utcnow_iso()
                payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
                preimage = f"{prev_hash}|{investigation_id or ''}|{event_type}|{actor}|{payload_json}|{recorded_at}"
                entry_hash = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
                cur.execute(
                    """
                    INSERT INTO audit_ledger
                        (investigation_id, event_type, actor, payload, payload_canonical, prev_hash, entry_hash, recorded_at)
                    VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s)
                    """,
                    (investigation_id, event_type, actor, payload_json, payload_json, prev_hash, entry_hash, recorded_at),
                )
            self.conn.commit()
            return entry_hash

    def list_audit_entries(
        self,
        investigation_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List recent hash-chained audit ledger entries (newest first) for team attribution."""
        cap = max(1, min(500, int(limit)))
        with self._lock:
            with self.conn.cursor() as cur:
                if investigation_id:
                    cur.execute(
                        """
                        SELECT seq, investigation_id::text, event_type, actor, payload, payload_canonical,
                               prev_hash, entry_hash, recorded_at::text
                        FROM audit_ledger
                        WHERE investigation_id = %s
                        ORDER BY seq DESC
                        LIMIT %s
                        """,
                        (investigation_id, cap),
                    )
                else:
                    cur.execute(
                        """
                        SELECT seq, investigation_id::text, event_type, actor, payload, payload_canonical,
                               prev_hash, entry_hash, recorded_at::text
                        FROM audit_ledger
                        ORDER BY seq DESC
                        LIMIT %s
                        """,
                        (cap,),
                    )
                rows = cur.fetchall()
        return [
            {
                "seq": int(r["seq"]),
                "investigation_id": str(r["investigation_id"]) if r.get("investigation_id") else None,
                "event_type": str(r["event_type"]),
                "actor": str(r["actor"]),
                "payload": dict(_as_json_obj(r.get("payload")) or {}),
                "prev_hash": str(r["prev_hash"]),
                "entry_hash": str(r["entry_hash"]),
                "recorded_at": str(r["recorded_at"]),
            }
            for r in rows
        ]

    def verify_audit_chain(self) -> tuple[bool, int, str]:
        """Cryptographically verify the entire append-only SHA-256 audit hash chain."""
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT seq, investigation_id::text, event_type, actor,
                       payload, payload_canonical, prev_hash, entry_hash, recorded_at::text
                FROM audit_ledger
                ORDER BY seq ASC
                """
            )
            rows = cur.fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            if str(row["prev_hash"]) != expected_prev:
                return False, len(rows), f"Broken prev_hash link at seq={row['seq']}."
            canon = row.get("payload_canonical")
            if not canon:
                canon = json.dumps(_as_json_obj(row["payload"]), sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            inv_str = row.get("investigation_id") or ""
            preimage = f"{row['prev_hash']}|{inv_str}|{row['event_type']}|{row['actor']}|{canon}|{row['recorded_at']}"
            recomputed = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
            if recomputed != str(row["entry_hash"]):
                return False, len(rows), f"Tampered payload/hash detected at seq={row['seq']}!"
            expected_prev = str(row["entry_hash"])
        return True, len(rows), f"Audit ledger verified intact ({len(rows)} hash-chained entries)."
