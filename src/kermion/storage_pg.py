"""PostgreSQL 16 Dual-Graph Storage Adapter (`psycopg` v3).

Provides production PostgreSQL 16 persistence parity with `DualGraphStore` (SQLite),
leveraging `JSONB`, `UUID`, `TIMESTAMPTZ`, and native `CIDR` GiST index lookups from
`sql/schema_postgres.sql`.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .models import (
    EntityRecord,
    EntityType,
    EvidenceReceipt,
    HygieneAction,
    Investigation,
    PAPMode,
    TLPLevel,
    normalize_entity_value,
    utcnow_iso,
)
from .storage import GENESIS_HASH


SCHEMA_SQL_PATH = Path(__file__).resolve().parent.parent.parent / "sql" / "schema_postgres.sql"


class PostgresDualGraphStore:
    """Production PostgreSQL 16 Dual-Graph backend using psycopg3."""

    def __init__(self, dsn: str, auto_migrate: bool = True) -> None:
        try:
            import psycopg  # type: ignore
            from psycopg.rows import dict_row  # type: ignore
        except ImportError as exc:
            raise RuntimeError(
                "PostgreSQL backend requires optional dependency: `pip install 'psycopg[binary]>=3.2'`."
            ) from exc

        self.dsn = dsn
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
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO investigations
                    (title, objective, seed_type, seed_value, tlp_level, pap_mode, max_hops, max_intents)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                RETURNING id::text, created_at::text, updated_at::text
                """,
                (title, objective, seed_type.value, norm_seed, tlp_level.value, pap_mode.value, max_hops, max_intents),
            )
            row = cur.fetchone()
        self.conn.commit()
        inv = Investigation(
            id=row["id"],
            title=title,
            objective=objective,
            seed_type=seed_type,
            seed_value=norm_seed,
            tlp_level=tlp_level,
            pap_mode=pap_mode,
            status="running",
            max_hops=max_hops,
            max_intents=max_intents,
            created_at=row["created_at"],
            updated_at=row["updated_at"],
        )
        self.append_audit("investigation_created", "main_coordinator", {"title": title, "seed": norm_seed}, inv.id)
        return inv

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
        with self.conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO entities
                    (entity_type, canonical_value, display_label, tlp_level,
                     pivot_quality_score, hygiene_status, hygiene_reason, attributes)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                ON CONFLICT (entity_type, canonical_value) DO UPDATE SET
                    pivot_quality_score = EXCLUDED.pivot_quality_score,
                    hygiene_status = EXCLUDED.hygiene_status,
                    hygiene_reason = COALESCE(EXCLUDED.hygiene_reason, entities.hygiene_reason),
                    attributes = entities.attributes || EXCLUDED.attributes,
                    last_observed_at = NOW()
                RETURNING id::text, attributes, valid_from::text, first_observed_at::text, last_observed_at::text
                """,
                (
                    entity_type.value,
                    norm,
                    norm,
                    tlp_level.value,
                    pivot_quality_score,
                    hygiene_status.value,
                    hygiene_reason,
                    json.dumps(attrs),
                ),
            )
            row = cur.fetchone()
        self.conn.commit()
        return EntityRecord(
            id=row["id"],
            entity_type=entity_type,
            canonical_value=norm,
            display_label=norm,
            tlp_level=tlp_level,
            pivot_quality_score=pivot_quality_score,
            hygiene_status=hygiene_status,
            hygiene_reason=hygiene_reason,
            attributes=dict(row["attributes"] or {}),
            valid_from=row["valid_from"],
            first_observed_at=row["first_observed_at"],
            last_observed_at=row["last_observed_at"],
        )

    def lookup_hygiene_cidr(self, ip_str: str) -> dict[str, Any] | None:
        """Fast PostgreSQL `inet << cidr` GiST lookup against `pivot_hygiene_cidrs`."""
        with self.conn.cursor() as cur:
            cur.execute(
                "SELECT network::text, category, action, source_list FROM pivot_hygiene_cidrs WHERE %s::inet <<= network LIMIT 1",
                (ip_str,),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def append_audit(
        self,
        event_type: str,
        actor: str,
        payload: dict[str, Any],
        investigation_id: str | None = None,
    ) -> str:
        with self.conn.cursor() as cur:
            cur.execute("SELECT entry_hash FROM audit_ledger ORDER BY seq DESC LIMIT 1")
            last = cur.fetchone()
            prev_hash = last["entry_hash"] if last else GENESIS_HASH
            recorded_at = utcnow_iso()
            payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
            preimage = f"{prev_hash}|{investigation_id or ''}|{event_type}|{actor}|{payload_json}|{recorded_at}"
            entry_hash = hashlib.sha256(preimage.encode("utf-8")).hexdigest()
            cur.execute(
                """
                INSERT INTO audit_ledger (investigation_id, event_type, actor, payload, prev_hash, entry_hash, recorded_at)
                VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s)
                """,
                (investigation_id, event_type, actor, payload_json, prev_hash, entry_hash, recorded_at),
            )
        self.conn.commit()
        return entry_hash
