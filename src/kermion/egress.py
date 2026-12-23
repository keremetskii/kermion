"""Async OSINT Dispatcher, Noise-Governor Profiles, and TLP-Safe SQLite Disk TTL Cache.

Inspired by ARTEX's noise-governor pacing and production egress controls:
  - `NoiseProfile` (`quiet | balanced | aggressive`): per-host pacing, jitter, and
    RFC 9110 `Retry-After` backoff calculation.
  - `OSINTTTLResponseCache`: SQLite-backed disk cache for passive OSINT lookups that
    strictly bypasses read AND write for `TLP:RED` and `TLP:AMBER+STRICT` indicators so
    sensitive observables never leak into shared cache files.
  - `AsyncConnectorDispatcher`: concurrent `asyncio.gather` worker pool with bounded
    global and per-connector semaphores running existing `BaseConnector` workers via
    `asyncio.to_thread()` while preserving full TLP/PAP/SHA-256 receipt invariants.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import random
import sqlite3
import time
from typing import Any

from .admiralty import lookup_source_reliability
from .connectors.base import BaseConnector
from .models import (
    ConnectorResult,
    EntityType,
    EvidenceReceipt,
    PAPMode,
    RelationshipType,
    TLPLevel,
    normalize_entity_value,
)
from .policy import SecurityPolicyEngine


@dataclass(frozen=True)
class NoiseProfile:
    name: str
    min_interval_seconds: float
    max_concurrency: int
    per_connector_concurrency: int
    jitter_ratio: float
    retry_backoff_base: float
    max_retries: int

    def compute_delay(
        self,
        elapsed_seconds: float,
        *,
        retry_after_header: str | None = None,
        rng: random.Random | None = None,
    ) -> float:
        if retry_after_header:
            raw = retry_after_header.strip()
            if raw.isdigit():
                return float(min(int(raw), 120))
        remaining = max(0.0, self.min_interval_seconds - max(0.0, elapsed_seconds))
        if remaining <= 0.0:
            return 0.0
        r = rng or random
        jitter = remaining * self.jitter_ratio * r.uniform(-1.0, 1.0)
        return round(max(0.0, remaining + jitter), 4)


NOISE_PROFILES: dict[str, NoiseProfile] = {
    "quiet": NoiseProfile(
        name="quiet",
        min_interval_seconds=1.5,
        max_concurrency=2,
        per_connector_concurrency=1,
        jitter_ratio=0.35,
        retry_backoff_base=2.0,
        max_retries=2,
    ),
    "balanced": NoiseProfile(
        name="balanced",
        min_interval_seconds=0.35,
        max_concurrency=6,
        per_connector_concurrency=2,
        jitter_ratio=0.15,
        retry_backoff_base=1.0,
        max_retries=2,
    ),
    "aggressive": NoiseProfile(
        name="aggressive",
        min_interval_seconds=0.05,
        max_concurrency=12,
        per_connector_concurrency=4,
        jitter_ratio=0.05,
        retry_backoff_base=0.5,
        max_retries=3,
    ),
}


def get_noise_profile(name: str = "balanced") -> NoiseProfile:
    key = (name or "balanced").strip().lower()
    if key not in NOISE_PROFILES:
        raise ValueError(f"Unknown noise profile '{name}'. Choose from: {sorted(NOISE_PROFILES)}.")
    return NOISE_PROFILES[key]


CACHE_SCHEMA = """
CREATE TABLE IF NOT EXISTS osint_ttl_cache (
    cache_key       TEXT PRIMARY KEY,
    connector_name  TEXT NOT NULL,
    entity_type     TEXT NOT NULL,
    canonical_value TEXT NOT NULL,
    payload_json    TEXT NOT NULL,
    stored_at       REAL NOT NULL,
    expires_at      REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_osint_cache_exp ON osint_ttl_cache(expires_at);
"""


def _serialize_connector_result(res: ConnectorResult) -> str:
    data = {
        "source_name": res.source_name,
        "query_ref": res.query_ref,
        "raw_payload": res.raw_payload,
        "facts": list(res.facts),
        "entities": [[et.value, val, attrs] for et, val, attrs in res.entities],
        "relationships": [
            [s_et.value, s_val, r_t.value, t_et.value, t_val, r_attrs]
            for s_et, s_val, r_t, t_et, t_val, r_attrs in res.relationships
        ],
        "root_origin_id": res.root_origin_id,
        "tainted_untrusted": res.tainted_untrusted,
        "prompt_injection_hit": res.prompt_injection_hit,
    }
    return json.dumps(data, sort_keys=True, ensure_ascii=False)


def _deserialize_connector_result(raw_json: str) -> ConnectorResult:
    data = json.loads(raw_json)
    return ConnectorResult(
        source_name=str(data["source_name"]),
        query_ref=str(data["query_ref"]),
        raw_payload=data["raw_payload"],
        facts=list(data.get("facts", [])),
        entities=[(EntityType(et), str(v), dict(a or {})) for et, v, a in data.get("entities", [])],
        relationships=[
            (EntityType(s_et), str(s_v), RelationshipType(rt), EntityType(t_et), str(t_v), dict(ra or {}))
            for s_et, s_v, rt, t_et, t_v, ra in data.get("relationships", [])
        ],
        root_origin_id=data.get("root_origin_id"),
        tainted_untrusted=bool(data.get("tainted_untrusted", False)),
        prompt_injection_hit=bool(data.get("prompt_injection_hit", False)),
    )


class OSINTTTLResponseCache:
    """SQLite-backed disk TTL cache for passive OSINT lookups (strictly bypassed on TLP:RED/AMBER+STRICT)."""

    def __init__(self, db_path: str | Path = ":memory:", default_ttl_seconds: int = 3600) -> None:
        self.db_path = str(db_path)
        self.default_ttl_seconds = max(1, int(default_ttl_seconds))
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(CACHE_SCHEMA)
        self.conn.commit()
        self.hits = 0
        self.misses = 0
        self.tlp_bypasses = 0

    def close(self) -> None:
        self.conn.close()

    @staticmethod
    def _is_tlp_blocked_from_cache(tlp: TLPLevel) -> bool:
        return tlp in (TLPLevel.RED, TLPLevel.AMBER_STRICT)

    @staticmethod
    def _make_key(connector_name: str, entity_type: EntityType, value: str) -> str:
        norm = normalize_entity_value(entity_type, value)
        raw = f"{connector_name.strip().lower()}|{entity_type.value}|{norm}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    def get(
        self,
        connector_name: str,
        entity_type: EntityType,
        value: str,
        *,
        tlp: TLPLevel = TLPLevel.CLEAR,
        now_ts: float | None = None,
    ) -> ConnectorResult | None:
        if self._is_tlp_blocked_from_cache(tlp):
            self.tlp_bypasses += 1
            return None
        key = self._make_key(connector_name, entity_type, value)
        ts = time.time() if now_ts is None else now_ts
        row = self.conn.execute(
            "SELECT payload_json, expires_at FROM osint_ttl_cache WHERE cache_key = ?",
            (key,),
        ).fetchone()
        if not row:
            self.misses += 1
            return None
        if float(row["expires_at"]) <= ts:
            self.conn.execute("DELETE FROM osint_ttl_cache WHERE cache_key = ?", (key,))
            self.conn.commit()
            self.misses += 1
            return None
        self.hits += 1
        return _deserialize_connector_result(row["payload_json"])

    def put(
        self,
        connector_name: str,
        entity_type: EntityType,
        value: str,
        result: ConnectorResult,
        *,
        tlp: TLPLevel = TLPLevel.CLEAR,
        ttl_seconds: int | None = None,
        now_ts: float | None = None,
    ) -> bool:
        if self._is_tlp_blocked_from_cache(tlp):
            self.tlp_bypasses += 1
            return False
        key = self._make_key(connector_name, entity_type, value)
        norm = normalize_entity_value(entity_type, value)
        ts = time.time() if now_ts is None else now_ts
        ttl = self.default_ttl_seconds if ttl_seconds is None else max(1, int(ttl_seconds))
        self.conn.execute(
            """
            INSERT OR REPLACE INTO osint_ttl_cache
                (cache_key, connector_name, entity_type, canonical_value, payload_json, stored_at, expires_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (key, connector_name, entity_type.value, norm, _serialize_connector_result(result), ts, ts + ttl),
        )
        self.conn.commit()
        return True

    def purge_expired(self, now_ts: float | None = None) -> int:
        ts = time.time() if now_ts is None else now_ts
        cur = self.conn.execute("DELETE FROM osint_ttl_cache WHERE expires_at <= ?", (ts,))
        self.conn.commit()
        return int(cur.rowcount)

    def stats(self) -> dict[str, int]:
        row = self.conn.execute("SELECT COUNT(*) AS cnt FROM osint_ttl_cache").fetchone()
        return {
            "entries": int(row["cnt"]) if row else 0,
            "hits": self.hits,
            "misses": self.misses,
            "tlp_bypasses": self.tlp_bypasses,
        }


@dataclass
class DispatchTask:
    connector: BaseConnector
    entity_type: EntityType
    value: str


@dataclass
class DispatchOutcome:
    connector_name: str
    entity_type: EntityType
    value: str
    result: ConnectorResult | None
    receipt: EvidenceReceipt | None
    message: str
    from_cache: bool = False
    error: str | None = None


class AsyncConnectorDispatcher:
    """Concurrent asyncio OSINT worker pool enforcing NoiseProfile, PolicyEngine, and TTL Cache."""

    def __init__(
        self,
        *,
        policy: SecurityPolicyEngine | None = None,
        noise_profile: str | NoiseProfile = "balanced",
        cache: OSINTTTLResponseCache | None = None,
    ) -> None:
        self.policy = policy or SecurityPolicyEngine()
        self.profile = noise_profile if isinstance(noise_profile, NoiseProfile) else get_noise_profile(noise_profile)
        self.cache = cache

    async def execute_batch(
        self,
        *,
        investigation_id: str,
        tasks: list[DispatchTask],
        tlp: TLPLevel = TLPLevel.CLEAR,
        pap: PAPMode = PAPMode.PASSIVE_ONLY,
        hitl_approval_token: str | None = None,
    ) -> list[DispatchOutcome]:
        global_sem = asyncio.Semaphore(self.profile.max_concurrency)
        conn_sems: dict[str, asyncio.Semaphore] = {}

        async def _run_one(task: DispatchTask) -> DispatchOutcome:
            cname = task.connector.name
            csem = conn_sems.setdefault(cname, asyncio.Semaphore(self.profile.per_connector_concurrency))
            async with global_sem, csem:
                # 1. Policy gate ALWAYS runs before cache lookup so TLP:RED blocks external connectors!
                decision = self.policy.check_connector_call(
                    tlp=tlp,
                    pap=pap,
                    source_name=cname,
                    is_external=task.connector.is_external,
                    is_active=task.connector.is_active,
                    hitl_approval_token=hitl_approval_token,
                )
                if not decision.allowed:
                    return DispatchOutcome(
                        connector_name=cname,
                        entity_type=task.entity_type,
                        value=task.value,
                        result=None,
                        receipt=None,
                        message=decision.reason,
                    )

                # 2. TLP-safe SQLite TTL cache check
                if self.cache is not None:
                    cached = self.cache.get(cname, task.entity_type, task.value, tlp=tlp)
                    if cached is not None:
                        receipt = EvidenceReceipt.mint(
                            investigation_id=investigation_id,
                            source_name=cached.source_name,
                            source_reliability=lookup_source_reliability(cached.source_name),
                            query_ref=cached.query_ref,
                            raw_payload=cached.raw_payload,
                            tlp_level=tlp,
                            root_origin_id=cached.root_origin_id,
                            tainted_untrusted=cached.tainted_untrusted,
                            prompt_injection_hit=cached.prompt_injection_hit,
                        )
                        return DispatchOutcome(
                            connector_name=cname,
                            entity_type=task.entity_type,
                            value=task.value,
                            result=cached,
                            receipt=receipt,
                            message="ok:cache_hit",
                            from_cache=True,
                        )

                # 3. Run synchronous connector worker inside thread pool
                try:
                    result, receipt, msg = await asyncio.to_thread(
                        task.connector.execute_guarded,
                        investigation_id,
                        task.entity_type,
                        task.value,
                        tlp,
                        pap,
                        self.policy,
                        hitl_approval_token,
                    )
                except Exception as exc:
                    return DispatchOutcome(
                        connector_name=cname,
                        entity_type=task.entity_type,
                        value=task.value,
                        result=None,
                        receipt=None,
                        message="worker_error",
                        error=str(exc),
                    )

                if result is not None and self.cache is not None:
                    self.cache.put(cname, task.entity_type, task.value, result, tlp=tlp)
                return DispatchOutcome(
                    connector_name=cname,
                    entity_type=task.entity_type,
                    value=task.value,
                    result=result,
                    receipt=receipt,
                    message=msg,
                    from_cache=False,
                )

        return list(await asyncio.gather(*(_run_one(t) for t in tasks)))
