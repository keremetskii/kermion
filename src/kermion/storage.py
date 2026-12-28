"""Dual-Graph Persistence Layer + Active-SLAM Frontier + Silent Overlaps + Hash-Chained Audit Ledger.

Mirrors `sql/schema_postgres.sql` on zero-setup SQLite (stdlib) for instant local development,
offline testing, and single-analyst runs — while sharing the exact relational Dual-Graph model
designed for PostgreSQL 16 in multi-user Docker deployments.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import sqlite3
import threading
import time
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


GENESIS_HASH = "0" * 64

SQLITE_SCHEMA = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS entities (
    id                  TEXT PRIMARY KEY,
    entity_type         TEXT NOT NULL,
    canonical_value     TEXT NOT NULL,
    display_label       TEXT NOT NULL,
    tlp_level           TEXT NOT NULL DEFAULT 'CLEAR',
    pivot_quality_score INTEGER NOT NULL DEFAULT 100,
    hygiene_status      TEXT NOT NULL DEFAULT 'allow',
    hygiene_reason      TEXT,
    attributes_json     TEXT NOT NULL DEFAULT '{}',
    valid_from          TEXT NOT NULL,
    valid_to            TEXT,
    first_observed_at   TEXT NOT NULL,
    last_observed_at    TEXT NOT NULL,
    UNIQUE (entity_type, canonical_value)
);

CREATE TABLE IF NOT EXISTS evidence_receipts (
    id                  TEXT PRIMARY KEY,
    investigation_id    TEXT NOT NULL,
    source_name         TEXT NOT NULL,
    source_reliability  TEXT NOT NULL DEFAULT 'F',
    root_origin_id      TEXT NOT NULL,
    query_ref           TEXT NOT NULL,
    content_sha256      TEXT NOT NULL,
    tlp_level           TEXT NOT NULL DEFAULT 'CLEAR',
    tainted_untrusted   INTEGER NOT NULL DEFAULT 0,
    prompt_injection_hit INTEGER NOT NULL DEFAULT 0,
    raw_payload_json    TEXT NOT NULL,
    collected_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relationships (
    id                  TEXT PRIMARY KEY,
    source_entity_id    TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    target_entity_id    TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    rel_type            TEXT NOT NULL,
    confidence          INTEGER NOT NULL DEFAULT 70,
    admiralty_grade     TEXT NOT NULL DEFAULT 'B2',
    evidence_receipt_id TEXT NOT NULL REFERENCES evidence_receipts(id),
    campaign_note       TEXT,
    attributes_json     TEXT NOT NULL DEFAULT '{}',
    observed_at         TEXT NOT NULL,
    UNIQUE (source_entity_id, target_entity_id, rel_type, evidence_receipt_id)
);

CREATE TABLE IF NOT EXISTS investigations (
    id                  TEXT PRIMARY KEY,
    title               TEXT NOT NULL,
    objective           TEXT NOT NULL,
    seed_type           TEXT NOT NULL,
    seed_value          TEXT NOT NULL,
    tlp_level           TEXT NOT NULL DEFAULT 'CLEAR',
    pap_mode            TEXT NOT NULL DEFAULT 'PASSIVE_ONLY',
    status              TEXT NOT NULL DEFAULT 'running',
    max_hops            INTEGER NOT NULL DEFAULT 2,
    max_intents         INTEGER NOT NULL DEFAULT 40,
    intents_executed    INTEGER NOT NULL DEFAULT 0,
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exploration_nodes (
    id                  TEXT PRIMARY KEY,
    investigation_id    TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    node_type           TEXT NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending',
    priority            INTEGER NOT NULL DEFAULT 50,
    hop_depth           INTEGER NOT NULL DEFAULT 0,
    title               TEXT NOT NULL,
    content_json        TEXT NOT NULL DEFAULT '{}',
    admiralty_grade     TEXT,
    icd203_likelihood   TEXT,
    analytic_confidence TEXT,
    evidence_receipt_id TEXT REFERENCES evidence_receipts(id),
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exploration_edges (
    id                  TEXT PRIMARY KEY,
    investigation_id    TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    from_node_id        TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    to_node_id          TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    edge_type           TEXT NOT NULL,
    created_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS investigation_anchors (
    investigation_id    TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    exploration_node_id TEXT NOT NULL REFERENCES exploration_nodes(id) ON DELETE CASCADE,
    entity_id           TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    hop_depth           INTEGER NOT NULL DEFAULT 0,
    explored_connectors_json TEXT NOT NULL DEFAULT '[]',
    anchored_at         TEXT NOT NULL,
    PRIMARY KEY (exploration_node_id, entity_id)
);

CREATE TABLE IF NOT EXISTS audit_ledger (
    seq                 INTEGER PRIMARY KEY AUTOINCREMENT,
    investigation_id    TEXT,
    event_type          TEXT NOT NULL,
    actor               TEXT NOT NULL,
    payload_json        TEXT NOT NULL,
    prev_hash           TEXT NOT NULL,
    entry_hash          TEXT NOT NULL UNIQUE,
    recorded_at         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS receipt_retractions (
    receipt_id          TEXT PRIMARY KEY REFERENCES evidence_receipts(id) ON DELETE CASCADE,
    investigation_id    TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    reason              TEXT NOT NULL,
    retracted_by        TEXT NOT NULL DEFAULT 'analyst',
    retracted_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tlp_sensitive_values (
    investigation_id    TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    normalized_value    TEXT NOT NULL,
    tlp_level           TEXT NOT NULL,
    source_name         TEXT NOT NULL DEFAULT 'sidecar',
    recorded_at         TEXT NOT NULL,
    PRIMARY KEY (investigation_id, normalized_value)
);

CREATE TABLE IF NOT EXISTS entity_sightings (
    id                  TEXT PRIMARY KEY,
    entity_id           TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    investigation_id    TEXT REFERENCES investigations(id) ON DELETE SET NULL,
    sighting_type       TEXT NOT NULL,
    source_name         TEXT NOT NULL DEFAULT 'analyst',
    confidence          INTEGER NOT NULL DEFAULT 80,
    note                TEXT,
    observed_at         TEXT NOT NULL,
    recorded_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_entity_sightings_entity ON entity_sightings (entity_id, observed_at);

CREATE TABLE IF NOT EXISTS unc_clusters (
    id                  TEXT PRIMARY KEY,
    cluster_code        TEXT NOT NULL UNIQUE,
    status              TEXT NOT NULL DEFAULT 'active',
    graduated_name      TEXT,
    motivation          TEXT NOT NULL DEFAULT 'Unknown',
    summary             TEXT NOT NULL DEFAULT '',
    metadata_json       TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL,
    updated_at          TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS unc_cluster_cases (
    cluster_id          TEXT NOT NULL REFERENCES unc_clusters(id) ON DELETE CASCADE,
    investigation_id    TEXT NOT NULL REFERENCES investigations(id) ON DELETE CASCADE,
    attached_by         TEXT NOT NULL DEFAULT 'analyst',
    rationale           TEXT NOT NULL DEFAULT '',
    attached_at         TEXT NOT NULL,
    PRIMARY KEY (cluster_id, investigation_id)
);

CREATE TABLE IF NOT EXISTS unc_cluster_transitions (
    id                  TEXT PRIMARY KEY,
    source_cluster_id   TEXT NOT NULL REFERENCES unc_clusters(id) ON DELETE CASCADE,
    target_cluster_id   TEXT REFERENCES unc_clusters(id) ON DELETE SET NULL,
    transition_type     TEXT NOT NULL,
    actor               TEXT NOT NULL DEFAULT 'analyst',
    rationale           TEXT NOT NULL,
    overlap_score       REAL,
    evidence_sha256     TEXT NOT NULL,
    details_json        TEXT NOT NULL DEFAULT '{}',
    created_at          TEXT NOT NULL
);
"""


@dataclass
class SilentOverlap:
    entity: EntityRecord
    current_investigation_id: str
    overlapping_investigation_ids: list[str]
    overlapping_titles: list[str]


class DualGraphStore:
    """Single-DB Dual-Graph store with deterministic deduplication & audit hash chain."""

    def __init__(self, db_path: str | Path = ":memory:") -> None:
        self.db_path = str(db_path)
        self._lock = threading.RLock()
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        with self._lock:
            if self.db_path != ":memory:":
                self.conn.execute("PRAGMA journal_mode=WAL;")
                self.conn.execute("PRAGMA synchronous=NORMAL;")
                self.conn.execute("PRAGMA busy_timeout=5000;")
            self.conn.executescript(SQLITE_SCHEMA)
            self.conn.commit()

    def close(self) -> None:
        with self._lock:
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
        now = utcnow_iso()
        inv = Investigation(
            id=new_id(),
            title=title,
            objective=objective,
            seed_type=seed_type,
            seed_value=normalize_entity_value(seed_type, seed_value),
            tlp_level=tlp_level,
            pap_mode=pap_mode,
            status="running",
            max_hops=max_hops,
            max_intents=max_intents,
            intents_executed=0,
            created_at=now,
            updated_at=now,
        )
        self.conn.execute(
            """
            INSERT INTO investigations
                (id, title, objective, seed_type, seed_value, tlp_level, pap_mode, status,
                 max_hops, max_intents, intents_executed, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                inv.id,
                inv.title,
                inv.objective,
                inv.seed_type.value,
                inv.seed_value,
                inv.tlp_level.value,
                inv.pap_mode.value,
                inv.status,
                inv.max_hops,
                inv.max_intents,
                inv.intents_executed,
                inv.created_at,
                inv.updated_at,
            ),
        )
        self.conn.commit()
        self.append_audit(
            event_type="investigation_created",
            actor="main_coordinator",
            payload={"title": inv.title, "seed": f"{inv.seed_type.value}:{inv.seed_value}", "tlp": inv.tlp_level.value},
            investigation_id=inv.id,
        )
        return inv

    def get_investigation(self, investigation_id: str) -> Investigation | None:
        row = self.conn.execute("SELECT * FROM investigations WHERE id = ?", (investigation_id,)).fetchone()
        if not row:
            return None
        return Investigation(
            id=row["id"],
            title=row["title"],
            objective=row["objective"],
            seed_type=EntityType(row["seed_type"]),
            seed_value=row["seed_value"],
            tlp_level=TLPLevel(row["tlp_level"]),
            pap_mode=PAPMode(row["pap_mode"]),
            status=row["status"],
            max_hops=row["max_hops"],
            max_intents=row["max_intents"],
            intents_executed=row["intents_executed"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )

    def update_investigation_status(
        self,
        investigation_id: str,
        status: str,
        intents_executed: int | None = None,
    ) -> None:
        now = utcnow_iso()
        if intents_executed is not None:
            self.conn.execute(
                "UPDATE investigations SET status = ?, intents_executed = ?, updated_at = ? WHERE id = ?",
                (status, intents_executed, now, investigation_id),
            )
        else:
            self.conn.execute(
                "UPDATE investigations SET status = ?, updated_at = ? WHERE id = ?",
                (status, now, investigation_id),
            )
        self.conn.commit()

    # ------------------------------------------------------------------
    # Threat Reality Graph (Global Entities & Provenance-Bound Edges)
    # ------------------------------------------------------------------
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
        now = utcnow_iso()
        attrs = attributes or {}

        row = self.conn.execute(
            "SELECT * FROM entities WHERE entity_type = ? AND canonical_value = ?",
            (entity_type.value, norm),
        ).fetchone()

        if row:
            existing_attrs = json.loads(row["attributes_json"])
            merged_attrs = {**existing_attrs, **attrs}
            # Monotonic corroboration invariant: a later speculative hunting_lead write
            # MUST NEVER downgrade an already corroborated / confirmed_ioc entity!
            if existing_attrs.get("corroborated") is True:
                merged_attrs["corroborated"] = True
            if (
                existing_attrs.get("entity_disposition") == "confirmed_ioc"
                and attrs.get("entity_disposition") == "hunting_lead"
            ):
                merged_attrs["entity_disposition"] = "confirmed_ioc"
            if (
                existing_attrs.get("source")
                and attrs.get("entity_disposition") == "hunting_lead"
                and existing_attrs.get("corroborated") is True
            ):
                merged_attrs["source"] = existing_attrs["source"]
            # Preserve stricter hygiene status if already blocked/rerouted unless newly updated
            self.conn.execute(
                """
                UPDATE entities
                SET pivot_quality_score = ?, hygiene_status = ?, hygiene_reason = ?,
                    attributes_json = ?, last_observed_at = ?
                WHERE id = ?
                """,
                (
                    pivot_quality_score,
                    hygiene_status.value,
                    hygiene_reason or row["hygiene_reason"],
                    json.dumps(merged_attrs, sort_keys=True),
                    now,
                    row["id"],
                ),
            )
            self.conn.commit()
            return self._row_to_entity(
                self.conn.execute("SELECT * FROM entities WHERE id = ?", (row["id"],)).fetchone()
            )

        rec = EntityRecord(
            id=new_id(),
            entity_type=entity_type,
            canonical_value=norm,
            display_label=norm,
            tlp_level=tlp_level,
            pivot_quality_score=pivot_quality_score,
            hygiene_status=hygiene_status,
            hygiene_reason=hygiene_reason,
            attributes=attrs,
            valid_from=now,
            first_observed_at=now,
            last_observed_at=now,
        )
        self.conn.execute(
            """
            INSERT INTO entities
                (id, entity_type, canonical_value, display_label, tlp_level,
                 pivot_quality_score, hygiene_status, hygiene_reason, attributes_json,
                 valid_from, valid_to, first_observed_at, last_observed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                rec.id,
                rec.entity_type.value,
                rec.canonical_value,
                rec.display_label,
                rec.tlp_level.value,
                rec.pivot_quality_score,
                rec.hygiene_status.value,
                rec.hygiene_reason,
                json.dumps(rec.attributes, sort_keys=True),
                rec.valid_from,
                rec.valid_to,
                rec.first_observed_at,
                rec.last_observed_at,
            ),
        )
        self.conn.commit()
        return rec

    def _row_to_entity(self, row: sqlite3.Row) -> EntityRecord:
        return EntityRecord(
            id=row["id"],
            entity_type=EntityType(row["entity_type"]),
            canonical_value=row["canonical_value"],
            display_label=row["display_label"],
            tlp_level=TLPLevel(row["tlp_level"]),
            pivot_quality_score=row["pivot_quality_score"],
            hygiene_status=HygieneAction(row["hygiene_status"]),
            hygiene_reason=row["hygiene_reason"],
            attributes=json.loads(row["attributes_json"]),
            valid_from=row["valid_from"],
            valid_to=row["valid_to"],
            first_observed_at=row["first_observed_at"],
            last_observed_at=row["last_observed_at"],
        )

    def get_entity_by_value(self, entity_type: EntityType, value: str) -> EntityRecord | None:
        norm = normalize_entity_value(entity_type, value)
        row = self.conn.execute(
            "SELECT * FROM entities WHERE entity_type = ? AND canonical_value = ?",
            (entity_type.value, norm),
        ).fetchone()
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
        """Record an append-only positive, false_positive, expiration, or reconfirm sighting."""
        sid = new_id()
        now = utcnow_iso()
        obs = observed_at or now
        stype = str(sighting_type or "positive").strip().lower()
        conf = max(0, min(100, int(confidence)))
        with self._lock:
            self.conn.execute(
                """
                INSERT INTO entity_sightings
                    (id, entity_id, investigation_id, sighting_type, source_name, confidence, note, observed_at, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        rows = self.conn.execute(
            """
            SELECT id, entity_id, investigation_id, sighting_type, source_name, confidence, note, observed_at, recorded_at
            FROM entity_sightings
            WHERE entity_id = ?
            ORDER BY observed_at ASC, recorded_at ASC
            """,
            (entity_id,),
        ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "entity_id": str(r["entity_id"]),
                "investigation_id": str(r["investigation_id"]) if r["investigation_id"] else None,
                "sighting_type": str(r["sighting_type"]),
                "source_name": str(r["source_name"]),
                "confidence": int(r["confidence"]),
                "note": r["note"],
                "observed_at": str(r["observed_at"]),
                "recorded_at": str(r["recorded_at"]),
            }
            for r in rows
        ]

    def get_investigation_sightings(self, investigation_id: str) -> dict[str, list[dict[str, Any]]]:
        rows = self.conn.execute(
            """
            SELECT DISTINCT s.id, s.entity_id, s.investigation_id, s.sighting_type,
                            s.source_name, s.confidence, s.note, s.observed_at, s.recorded_at
            FROM entity_sightings s
            JOIN investigation_anchors a ON a.entity_id = s.entity_id
            WHERE a.investigation_id = ?
            ORDER BY s.observed_at ASC, s.recorded_at ASC
            """,
            (investigation_id,),
        ).fetchall()
        grouped: dict[str, list[dict[str, Any]]] = {}
        for r in rows:
            eid = str(r["entity_id"])
            grouped.setdefault(eid, []).append(
                {
                    "id": str(r["id"]),
                    "entity_id": eid,
                    "investigation_id": str(r["investigation_id"]) if r["investigation_id"] else None,
                    "sighting_type": str(r["sighting_type"]),
                    "source_name": str(r["source_name"]),
                    "confidence": int(r["confidence"]),
                    "note": r["note"],
                    "observed_at": str(r["observed_at"]),
                    "recorded_at": str(r["recorded_at"]),
                }
            )
        return grouped

    # ------------------------------------------------------------------
    # UNC Intrusion-Set Cluster Lifecycle (CF-087)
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
        self.conn.execute(
            """
            INSERT INTO unc_clusters
                (id, cluster_code, status, graduated_name, motivation, summary, metadata_json, created_at, updated_at)
            VALUES (?, ?, 'active', NULL, ?, ?, ?, ?, ?)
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
        row = self.conn.execute(
            "SELECT * FROM unc_clusters WHERE id = ? OR UPPER(cluster_code) = UPPER(?)",
            (key, key),
        ).fetchone()
        if not row:
            return None
        return {
            "id": str(row["id"]),
            "cluster_code": str(row["cluster_code"]),
            "status": str(row["status"]),
            "graduated_name": row["graduated_name"],
            "motivation": str(row["motivation"]),
            "summary": str(row["summary"]),
            "metadata": json.loads(row["metadata_json"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def list_unc_clusters(self, status: str | None = None) -> list[dict[str, Any]]:
        if status:
            rows = self.conn.execute(
                "SELECT * FROM unc_clusters WHERE status = ? ORDER BY created_at ASC",
                (status,),
            ).fetchall()
        else:
            rows = self.conn.execute("SELECT * FROM unc_clusters ORDER BY created_at ASC").fetchall()
        return [
            {
                "id": str(r["id"]),
                "cluster_code": str(r["cluster_code"]),
                "status": str(r["status"]),
                "graduated_name": r["graduated_name"],
                "motivation": str(r["motivation"]),
                "summary": str(r["summary"]),
                "metadata": json.loads(r["metadata_json"]),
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
        self.conn.execute(
            """
            INSERT INTO unc_cluster_cases (cluster_id, investigation_id, attached_by, rationale, attached_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(cluster_id, investigation_id) DO UPDATE SET
                attached_by = excluded.attached_by,
                rationale = excluded.rationale,
                attached_at = excluded.attached_at
            """,
            (cluster_id, investigation_id, attached_by, rationale, now),
        )
        self.conn.execute("UPDATE unc_clusters SET updated_at = ? WHERE id = ?", (now, cluster_id))
        self.conn.commit()
        return {
            "cluster_id": cluster_id,
            "investigation_id": investigation_id,
            "attached_by": attached_by,
            "rationale": rationale,
            "attached_at": now,
        }

    def detach_case_from_unc_cluster(self, cluster_id: str, investigation_id: str) -> None:
        self.conn.execute(
            "DELETE FROM unc_cluster_cases WHERE cluster_id = ? AND investigation_id = ?",
            (cluster_id, investigation_id),
        )
        self.conn.execute("UPDATE unc_clusters SET updated_at = ? WHERE id = ?", (utcnow_iso(), cluster_id))
        self.conn.commit()

    def get_unc_cluster_case_ids(self, cluster_id: str) -> list[str]:
        rows = self.conn.execute(
            "SELECT investigation_id FROM unc_cluster_cases WHERE cluster_id = ? ORDER BY attached_at ASC",
            (cluster_id,),
        ).fetchall()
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
        self.conn.execute(
            """
            UPDATE unc_clusters
            SET status = ?, graduated_name = ?, metadata_json = ?, updated_at = ?
            WHERE id = ?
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
        self.conn.execute(
            """
            INSERT INTO unc_cluster_transitions
                (id, source_cluster_id, target_cluster_id, transition_type, actor,
                 rationale, overlap_score, evidence_sha256, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        rows = self.conn.execute(
            """
            SELECT * FROM unc_cluster_transitions
            WHERE source_cluster_id = ? OR target_cluster_id = ?
            ORDER BY created_at ASC
            """,
            (cluster_id, cluster_id),
        ).fetchall()
        return [
            {
                "id": str(r["id"]),
                "source_cluster_id": str(r["source_cluster_id"]),
                "target_cluster_id": str(r["target_cluster_id"]) if r["target_cluster_id"] else None,
                "transition_type": str(r["transition_type"]),
                "actor": str(r["actor"]),
                "rationale": str(r["rationale"]),
                "overlap_score": float(r["overlap_score"]) if r["overlap_score"] is not None else None,
                "evidence_sha256": str(r["evidence_sha256"]),
                "details": json.loads(r["details_json"]),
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
        """Every Threat Reality edge MUST anchor to an immutable EvidenceReceipt."""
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
        self.conn.execute(
            """
            INSERT OR IGNORE INTO relationships
                (id, source_entity_id, target_entity_id, rel_type, confidence,
                 admiralty_grade, evidence_receipt_id, campaign_note, attributes_json, observed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        self.conn.execute(
            """
            INSERT INTO evidence_receipts
                (id, investigation_id, source_name, source_reliability, root_origin_id,
                 query_ref, content_sha256, tlp_level, tainted_untrusted,
                 prompt_injection_hit, raw_payload_json, collected_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                1 if receipt.tainted_untrusted else 0,
                1 if receipt.prompt_injection_hit else 0,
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
        if include_retracted:
            rows = self.conn.execute(
                "SELECT * FROM evidence_receipts WHERE investigation_id = ? ORDER BY collected_at ASC",
                (investigation_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT er.*
                FROM evidence_receipts er
                LEFT JOIN receipt_retractions rr ON rr.receipt_id = er.id
                WHERE er.investigation_id = ? AND rr.receipt_id IS NULL
                ORDER BY er.collected_at ASC
                """,
                (investigation_id,),
            ).fetchall()
        return [
            EvidenceReceipt(
                id=r["id"],
                investigation_id=r["investigation_id"],
                source_name=r["source_name"],
                source_reliability=r["source_reliability"],
                root_origin_id=r["root_origin_id"],
                query_ref=r["query_ref"],
                content_sha256=r["content_sha256"],
                raw_payload=json.loads(r["raw_payload_json"]),
                tlp_level=TLPLevel(r["tlp_level"]),
                tainted_untrusted=bool(r["tainted_untrusted"]),
                prompt_injection_hit=bool(r["prompt_injection_hit"]),
                collected_at=r["collected_at"],
            )
            for r in rows
        ]

    def retract_receipt(
        self,
        receipt_id: str,
        reason: str,
        retracted_by: str = "analyst",
    ) -> dict[str, Any] | None:
        """Non-destructively retract an immutable EvidenceReceipt via append-only tombstone + audit log."""
        with self._lock:
            row = self.conn.execute(
                "SELECT id, investigation_id, source_name, content_sha256 FROM evidence_receipts WHERE id = ? OR id LIKE ? LIMIT 1",
                (receipt_id, f"{receipt_id}%"),
            ).fetchone()
            if not row:
                return None
            full_id = str(row["id"])
            inv_id = str(row["investigation_id"])
            now = utcnow_iso()
            self.conn.execute(
                """
                INSERT INTO receipt_retractions (receipt_id, investigation_id, reason, retracted_by, retracted_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(receipt_id) DO UPDATE SET
                    reason = excluded.reason,
                    retracted_by = excluded.retracted_by,
                    retracted_at = excluded.retracted_at
                """,
                (full_id, inv_id, reason, retracted_by, now),
            )
            self.conn.commit()
            self.append_audit(
                event_type="evidence_receipt_retracted",
                actor=retracted_by,
                payload={
                    "receipt_id": full_id,
                    "source_name": row["source_name"],
                    "content_sha256": row["content_sha256"],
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
        rows = self.conn.execute(
            "SELECT receipt_id, reason, retracted_by, retracted_at FROM receipt_retractions WHERE investigation_id = ?",
            (investigation_id,),
        ).fetchall()
        return {
            str(r["receipt_id"]): {
                "reason": str(r["reason"]),
                "retracted_by": str(r["retracted_by"]),
                "retracted_at": str(r["retracted_at"]),
            }
            for r in rows
        }

    # ------------------------------------------------------------------
    # Persistent Bell-LaPadula Sensitive Value Index (Cross-Server Egress Guard)
    # ------------------------------------------------------------------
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
        existing = self.conn.execute(
            "SELECT tlp_level FROM tlp_sensitive_values WHERE investigation_id = ? AND normalized_value = ?",
            (investigation_id, clean),
        ).fetchone()
        if existing and rank.get(existing["tlp_level"], 0) >= rank.get(tlp_level.value, 0):
            return
        now = utcnow_iso()
        self.conn.execute(
            """
            INSERT INTO tlp_sensitive_values (investigation_id, normalized_value, tlp_level, source_name, recorded_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(investigation_id, normalized_value) DO UPDATE SET
                tlp_level = excluded.tlp_level,
                source_name = excluded.source_name,
                recorded_at = excluded.recorded_at
            """,
            (investigation_id, clean, tlp_level.value, source_name, now),
        )
        self.conn.commit()

    def list_sensitive_values(
        self,
        investigation_id: str | None = None,
        include_global_red: bool = True,
    ) -> list[dict[str, str]]:
        if investigation_id and include_global_red:
            rows = self.conn.execute(
                """
                SELECT investigation_id, normalized_value, tlp_level, source_name, recorded_at
                FROM tlp_sensitive_values
                WHERE investigation_id = ? OR tlp_level IN ('RED', 'AMBER+STRICT')
                """,
                (investigation_id,),
            ).fetchall()
        elif investigation_id:
            rows = self.conn.execute(
                """
                SELECT investigation_id, normalized_value, tlp_level, source_name, recorded_at
                FROM tlp_sensitive_values
                WHERE investigation_id = ?
                """,
                (investigation_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT investigation_id, normalized_value, tlp_level, source_name, recorded_at FROM tlp_sensitive_values"
            ).fetchall()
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
        self.conn.execute(
            """
            INSERT INTO exploration_nodes
                (id, investigation_id, node_type, status, priority, hop_depth, title,
                 content_json, admiralty_grade, icd203_likelihood, analytic_confidence,
                 evidence_receipt_id, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
        self.conn.execute(
            """
            INSERT INTO exploration_edges (id, investigation_id, from_node_id, to_node_id, edge_type, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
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
        self.conn.execute(
            """
            INSERT OR IGNORE INTO investigation_anchors
                (investigation_id, exploration_node_id, entity_id, hop_depth, explored_connectors_json, anchored_at)
            VALUES (?, ?, ?, ?, '[]', ?)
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
        rows = self.conn.execute(
            """
            SELECT exploration_node_id, explored_connectors_json
            FROM investigation_anchors
            WHERE investigation_id = ? AND entity_id = ?
            """,
            (investigation_id, entity_id),
        ).fetchall()
        for row in rows:
            explored = set(json.loads(row["explored_connectors_json"]))
            explored.add(connector_name)
            self.conn.execute(
                """
                UPDATE investigation_anchors
                SET explored_connectors_json = ?
                WHERE exploration_node_id = ? AND entity_id = ?
                """,
                (json.dumps(sorted(explored)), row["exploration_node_id"], entity_id),
            )
        self.conn.commit()

    def get_active_slam_frontier(
        self,
        investigation_id: str,
        max_hops: int,
    ) -> list[tuple[EntityRecord, int, set[str]]]:
        """ARTEX-style Active-SLAM frontier: highest Pivot-Quality entities within hop budget."""
        rows = self.conn.execute(
            """
            SELECT e.*, MIN(a.hop_depth) AS min_hop,
                   GROUP_CONCAT(a.explored_connectors_json, '|||') AS explored_blobs
            FROM entities e
            JOIN investigation_anchors a ON a.entity_id = e.id
            WHERE a.investigation_id = ?
              AND a.hop_depth <= ?
            GROUP BY e.id
            ORDER BY min_hop ASC, e.pivot_quality_score DESC
            """,
            (investigation_id, max_hops),
        ).fetchall()

        frontier: list[tuple[EntityRecord, int, set[str]]] = []
        for row in rows:
            explored: set[str] = set()
            if row["explored_blobs"]:
                for blob in str(row["explored_blobs"]).split("|||"):
                    explored.update(json.loads(blob))
            frontier.append((self._row_to_entity(row), int(row["min_hop"]), explored))
        return frontier

    def get_investigation_entities(self, investigation_id: str) -> list[EntityRecord]:
        rows = self.conn.execute(
            """
            SELECT DISTINCT e.*
            FROM entities e
            JOIN investigation_anchors a ON a.entity_id = e.id
            WHERE a.investigation_id = ?
            ORDER BY e.entity_type, e.canonical_value
            """,
            (investigation_id,),
        ).fetchall()
        return [self._row_to_entity(r) for r in rows]

    def get_entity_fact_lineage(
        self,
        investigation_id: str,
    ) -> dict[str, dict[str, Any]]:
        """Map each entity_id to its min_hop, anchor exploration_node_ids, and relationship receipt_ids."""
        lineage: dict[str, dict[str, Any]] = {}
        anchor_rows = self.conn.execute(
            """
            SELECT entity_id, exploration_node_id, hop_depth
            FROM investigation_anchors
            WHERE investigation_id = ?
            ORDER BY hop_depth ASC, anchored_at ASC
            """,
            (investigation_id,),
        ).fetchall()
        for r in anchor_rows:
            eid = str(r["entity_id"])
            entry = lineage.setdefault(eid, {"min_hop": int(r["hop_depth"]), "node_ids": [], "receipt_ids": []})
            entry["min_hop"] = min(entry["min_hop"], int(r["hop_depth"]))
            nid = str(r["exploration_node_id"])
            if nid not in entry["node_ids"]:
                entry["node_ids"].append(nid)

        rel_rows = self.conn.execute(
            """
            SELECT r.source_entity_id, r.target_entity_id, r.evidence_receipt_id
            FROM relationships r
            JOIN evidence_receipts er ON er.id = r.evidence_receipt_id
            WHERE er.investigation_id = ?
            ORDER BY r.observed_at ASC
            """,
            (investigation_id,),
        ).fetchall()
        for r in rel_rows:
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
        if include_retracted:
            rows = self.conn.execute(
                """
                SELECT DISTINCT r.*
                FROM relationships r
                JOIN evidence_receipts er ON er.id = r.evidence_receipt_id
                WHERE er.investigation_id = ?
                ORDER BY r.observed_at ASC
                """,
                (investigation_id,),
            ).fetchall()
        else:
            rows = self.conn.execute(
                """
                SELECT DISTINCT r.*
                FROM relationships r
                JOIN evidence_receipts er ON er.id = r.evidence_receipt_id
                LEFT JOIN receipt_retractions rr ON rr.receipt_id = er.id
                WHERE er.investigation_id = ? AND rr.receipt_id IS NULL
                ORDER BY r.observed_at ASC
                """,
                (investigation_id,),
            ).fetchall()
        return [
            RelationshipRecord(
                id=r["id"],
                source_entity_id=r["source_entity_id"],
                target_entity_id=r["target_entity_id"],
                rel_type=RelationshipType(r["rel_type"]),
                evidence_receipt_id=r["evidence_receipt_id"],
                confidence=r["confidence"],
                admiralty_grade=r["admiralty_grade"],
                campaign_note=r["campaign_note"],
                attributes=json.loads(r["attributes_json"]),
                observed_at=r["observed_at"],
            )
            for r in rows
        ]

    def get_exploration_nodes(
        self,
        investigation_id: str,
        node_type: ExplorationNodeType | None = None,
    ) -> list[ExplorationNode]:
        if node_type:
            rows = self.conn.execute(
                "SELECT * FROM exploration_nodes WHERE investigation_id = ? AND node_type = ? ORDER BY created_at ASC",
                (investigation_id, node_type.value),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM exploration_nodes WHERE investigation_id = ? ORDER BY created_at ASC",
                (investigation_id,),
            ).fetchall()
        return [
            ExplorationNode(
                id=r["id"],
                investigation_id=r["investigation_id"],
                node_type=ExplorationNodeType(r["node_type"]),
                title=r["title"],
                status=NodeStatus(r["status"]),
                priority=r["priority"],
                hop_depth=r["hop_depth"],
                content=json.loads(r["content_json"]),
                admiralty_grade=r["admiralty_grade"],
                icd203_likelihood=r["icd203_likelihood"],
                analytic_confidence=r["analytic_confidence"],
                evidence_receipt_id=r["evidence_receipt_id"],
                created_at=r["created_at"],
                updated_at=r["updated_at"],
            )
            for r in rows
        ]

    # ------------------------------------------------------------------
    # Cross-Campaign "Silent Overlap" Discovery (Institutional Memory)
    # ------------------------------------------------------------------
    def find_silent_overlaps(
        self,
        investigation_id: str,
        min_pivot_quality: int = 70,
    ) -> list[SilentOverlap]:
        """Detect rare, high-quality entities shared between this case and historical cases."""
        rows = self.conn.execute(
            """
            SELECT e.*,
                   GROUP_CONCAT(DISTINCT other.investigation_id) AS other_inv_ids,
                   GROUP_CONCAT(DISTINCT inv.title) AS other_titles
            FROM entities e
            JOIN investigation_anchors cur
              ON cur.entity_id = e.id AND cur.investigation_id = ?
            JOIN investigation_anchors other
              ON other.entity_id = e.id AND other.investigation_id != ?
            JOIN investigations inv
              ON inv.id = other.investigation_id
            WHERE e.hygiene_status = 'allow'
              AND e.pivot_quality_score >= ?
            GROUP BY e.id
            ORDER BY e.pivot_quality_score DESC
            """,
            (investigation_id, investigation_id, min_pivot_quality),
        ).fetchall()

        overlaps: list[SilentOverlap] = []
        for row in rows:
            overlaps.append(
                SilentOverlap(
                    entity=self._row_to_entity(row),
                    current_investigation_id=investigation_id,
                    overlapping_investigation_ids=str(row["other_inv_ids"]).split(","),
                    overlapping_titles=str(row["other_titles"]).split(","),
                )
            )
        return overlaps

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
        """Append a hash-chained audit entry serialized via SQLite BEGIN IMMEDIATE for cross-process linearizability."""
        payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
        with self._lock:
            max_attempts = 12
            for attempt in range(max_attempts):
                started_tx = False
                try:
                    if not self.conn.in_transaction:
                        self.conn.execute("BEGIN IMMEDIATE")
                        started_tx = True
                    last = self.conn.execute(
                        "SELECT entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1"
                    ).fetchone()
                    prev_hash = last["entry_hash"] if last else GENESIS_HASH
                    recorded_at = utcnow_iso()
                    preimage = f"{prev_hash}|{investigation_id or ''}|{event_type}|{actor}|{payload_json}|{recorded_at}"
                    entry_hash = hashlib.sha256(preimage.encode("utf-8")).hexdigest()

                    self.conn.execute(
                        """
                        INSERT INTO audit_ledger (investigation_id, event_type, actor, payload_json, prev_hash, entry_hash, recorded_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (investigation_id, event_type, actor, payload_json, prev_hash, entry_hash, recorded_at),
                    )
                    self.conn.commit()
                    return entry_hash
                except sqlite3.OperationalError as exc:
                    if started_tx and self.conn.in_transaction:
                        self.conn.rollback()
                    msg = str(exc).lower()
                    if ("locked" in msg or "busy" in msg) and attempt < max_attempts - 1:
                        time.sleep(0.01 * (attempt + 1))
                        continue
                    raise
                except Exception:
                    if started_tx and self.conn.in_transaction:
                        self.conn.rollback()
                    raise
            raise RuntimeError("Failed to append audit_ledger entry after retries due to SQLite lock contention.")

    def list_audit_entries(
        self,
        investigation_id: str | None = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        """List recent hash-chained audit ledger entries (newest first) for team attribution."""
        cap = max(1, min(500, int(limit)))
        with self._lock:
            if investigation_id:
                rows = self.conn.execute(
                    """
                    SELECT seq, investigation_id, event_type, actor, payload_json, prev_hash, entry_hash, recorded_at
                    FROM audit_ledger
                    WHERE investigation_id = ?
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (investigation_id, cap),
                ).fetchall()
            else:
                rows = self.conn.execute(
                    """
                    SELECT seq, investigation_id, event_type, actor, payload_json, prev_hash, entry_hash, recorded_at
                    FROM audit_ledger
                    ORDER BY seq DESC
                    LIMIT ?
                    """,
                    (cap,),
                ).fetchall()
        return [
            {
                "seq": int(r["seq"]),
                "investigation_id": str(r["investigation_id"]) if r["investigation_id"] else None,
                "event_type": str(r["event_type"]),
                "actor": str(r["actor"]),
                "payload": json.loads(r["payload_json"]),
                "prev_hash": str(r["prev_hash"]),
                "entry_hash": str(r["entry_hash"]),
                "recorded_at": str(r["recorded_at"]),
            }
            for r in rows
        ]

    def verify_audit_chain(self) -> tuple[bool, int, str]:
        """Cryptographically verify the entire append-only audit chain."""
        with self._lock:
            rows = self.conn.execute("SELECT * FROM audit_ledger ORDER BY seq ASC").fetchall()
        expected_prev = GENESIS_HASH
        for row in rows:
            if row["prev_hash"] != expected_prev:
                return False, len(rows), f"Broken prev_hash link at seq={row['seq']}."
            preimage = (
                f"{row['prev_hash']}|{row['investigation_id'] or ''}|{row['event_type']}|"
                f"{row['actor']}|{row['payload_json']}|{row['recorded_at']}"
            )
            recomputed = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
            if recomputed != row["entry_hash"]:
                return False, len(rows), f"Tampered payload/hash detected at seq={row['seq']}!"
            expected_prev = row["entry_hash"]
        return True, len(rows), f"Audit ledger verified intact ({len(rows)} hash-chained entries)."
