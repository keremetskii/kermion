"""Contract & parity tests for CF-006 PostgreSQL 16 DualGraphStore + 3-service Docker Compose stack."""

from __future__ import annotations

import inspect
from pathlib import Path

from kermion.models import (
    EntityType,
    EvidenceReceipt,
    ExplorationNodeType,
    HygieneAction,
    NodeStatus,
    RelationshipType,
    TLPLevel,
)
from kermion.storage import DualGraphStore
from kermion.storage_pg import PostgresDualGraphStore, SCHEMA_SQL_PATH, open_dual_graph_store


class _MockPGCursor:
    """In-memory mock psycopg3 dict_row cursor executing PostgresDualGraphStore contract calls."""

    def __init__(self, state: dict) -> None:
        self.state = state
        self._result: list[dict] = []

    def __enter__(self) -> "_MockPGCursor":
        return self

    def __exit__(self, *args) -> None:  # noqa: ANN002
        return None

    def execute(self, sql: str, params=None) -> None:  # noqa: ANN001
        norm = " ".join(sql.split()).upper()
        self.state["queries"].append((norm, params))
        self._result = []

        if norm.startswith("INSERT INTO INVESTIGATIONS"):
            inv_id, title, obj, st, sv, tlp, pap, mh, mi, ca, ua = params
            row = {
                "id": inv_id, "title": title, "objective": obj, "seed_type": st, "seed_value": sv,
                "tlp_level": tlp, "pap_mode": pap, "status": "running", "max_hops": mh,
                "max_intents": mi, "intents_executed": 0, "created_at": ca, "updated_at": ua,
            }
            self.state["investigations"][inv_id] = row
            self._result = [row]
        elif "FROM INVESTIGATIONS WHERE ID =" in norm:
            row = self.state["investigations"].get(params[0])
            self._result = [row] if row else []
        elif norm.startswith("UPDATE INVESTIGATIONS SET STATUS"):
            inv_id = params[-1]
            if inv_id in self.state["investigations"]:
                self.state["investigations"][inv_id]["status"] = params[0]
                if len(params) == 4:
                    self.state["investigations"][inv_id]["intents_executed"] = params[1]
        elif norm.startswith("INSERT INTO ENTITIES"):
            eid, et, cv, dl, tlp, pqs, hs, hr, attrs, vf, fo, lo = params
            row = {
                "id": eid, "entity_type": et, "canonical_value": cv, "display_label": dl,
                "tlp_level": tlp, "pivot_quality_score": pqs, "hygiene_status": hs,
                "hygiene_reason": hr, "attributes": attrs, "valid_from": vf, "valid_to": None,
                "first_observed_at": fo, "last_observed_at": lo,
            }
            self.state["entities"][(et, cv)] = row
            self._result = [row]
        elif norm.startswith("SELECT ENTRY_HASH FROM AUDIT_LEDGER"):
            if self.state["audit"]:
                self._result = [{"entry_hash": self.state["audit"][-1]["entry_hash"]}]
        elif norm.startswith("INSERT INTO AUDIT_LEDGER"):
            inv_id, etype, actor, payload_j, canon_j, prev_h, entry_h, rec_at = params
            seq = len(self.state["audit"]) + 1
            self.state["audit"].append(
                {
                    "seq": seq, "investigation_id": inv_id, "event_type": etype, "actor": actor,
                    "payload": payload_j, "payload_canonical": canon_j, "prev_hash": prev_h,
                    "entry_hash": entry_h, "recorded_at": rec_at,
                }
            )
        elif "FROM AUDIT_LEDGER ORDER BY SEQ ASC" in norm:
            self._result = list(self.state["audit"])

    def fetchone(self):  # noqa: ANN201
        return self._result[0] if self._result else None

    def fetchall(self):  # noqa: ANN201
        return list(self._result)


class _MockPGConn:
    def __init__(self) -> None:
        self.state = {"investigations": {}, "entities": {}, "audit": [], "queries": []}
        self.committed = 0

    def cursor(self) -> _MockPGCursor:
        return _MockPGCursor(self.state)

    def commit(self) -> None:
        self.committed += 1

    def close(self) -> None:
        return None


def test_postgres_dual_graph_store_has_100_percent_public_method_and_signature_parity() -> None:
    sqlite_methods = {
        name: inspect.signature(getattr(DualGraphStore, name))
        for name in dir(DualGraphStore)
        if not name.startswith("_") and callable(getattr(DualGraphStore, name))
    }
    for name, sqlite_sig in sqlite_methods.items():
        assert hasattr(PostgresDualGraphStore, name), f"PostgresDualGraphStore missing method '{name}'"
        pg_sig = inspect.signature(getattr(PostgresDualGraphStore, name))
        assert list(pg_sig.parameters.keys()) == list(sqlite_sig.parameters.keys()), (
            f"Signature mismatch on '{name}': SQLite={sqlite_sig} vs Postgres={pg_sig}"
        )


def test_postgres_store_lifecycle_and_audit_chain_verification() -> None:
    conn = _MockPGConn()
    pg = PostgresDualGraphStore(conn=conn)
    inv = pg.create_investigation(
        title="PG Parity Case",
        objective="Verify Postgres Dual-Graph lifecycle & hash-chained audit.",
        seed_type=EntityType.IP,
        seed_value="45.133.1.42",
        tlp_level=TLPLevel.GREEN,
    )
    loaded = pg.get_investigation(inv.id)
    assert loaded is not None and loaded.title == "PG Parity Case"
    pg.update_investigation_status(inv.id, "completed", intents_executed=3)
    assert pg.get_investigation(inv.id).status == "completed"  # type: ignore[union-attr]

    ent = pg.upsert_entity(EntityType.IP, "45.133.1.42", hygiene_status=HygieneAction.ALLOW)
    assert ent.canonical_value == "45.133.1.42"

    rec = EvidenceReceipt.mint(inv.id, "shodan_api", "B", "shodan://45.133.1.42", {"ports": [443]})
    pg.save_receipt(rec)
    pg.add_relationship(ent.id, ent.id, RelationshipType.ASSOCIATED_WITH, rec.id)
    node = pg.add_exploration_node(inv.id, ExplorationNodeType.FACT, "Fact 1", status=NodeStatus.COMPLETED)
    pg.add_exploration_edge(inv.id, node.id, node.id, "yields")
    pg.anchor_entity(inv.id, node.id, ent.id, hop_depth=0)

    # Audit hash-chain verifies intact and catches tampering
    ok, count, _ = pg.verify_audit_chain()
    assert ok is True and count == 1
    conn.state["audit"][0]["payload_canonical"] = '{"tampered":true}'
    ok_bad, _, msg = pg.verify_audit_chain()
    assert ok_bad is False and "Tampered" in msg

    # Factory routes SQLite paths cleanly
    sq = open_dual_graph_store(":memory:")
    assert isinstance(sq, DualGraphStore)
    sq.close()


def test_postgres_schema_and_docker_compose_stack_integrity() -> None:
    root = Path(__file__).resolve().parent.parent
    schema_sql = SCHEMA_SQL_PATH.read_text(encoding="utf-8")
    for required in ("hop_depth", "payload_canonical", "rsi_lessons", "dreamer_batches", "pivot_hygiene_cidrs", "entity_sightings", "unc_clusters", "unc_cluster_cases", "unc_cluster_transitions"):
        assert required in schema_sql

    compose = (root / "docker-compose.yml").read_text(encoding="utf-8")
    for token in ("postgres:", "egress-proxy:", "kermion:", "127.0.0.1:5432:5432", "127.0.0.1:8088:8088", "127.0.0.1:8787:8787", "HTTP_PROXY:"):
        assert token in compose
    assert (root / "Dockerfile").is_file()
