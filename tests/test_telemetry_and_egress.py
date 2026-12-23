"""Tests for LLM Context Telemetry, Cache-Prefix Split, Noise Profiles, TTL Cache & Async OSINT Dispatcher."""

from __future__ import annotations

import asyncio
from pathlib import Path

from kermion.connectors.base import BaseConnector
from kermion.egress import AsyncConnectorDispatcher, DispatchTask, OSINTTTLResponseCache, get_noise_profile
from kermion.engine import KermionEngine
from kermion.llm import LLMRouter, LLMRouterConfig
from kermion.models import ConnectorResult, EntityType, PAPMode, TLPLevel
from kermion.storage import DualGraphStore


class _CountingOSINTConnector(BaseConnector):
    name = "mock_osint"
    supported_entity_types = (EntityType.IP,)
    is_external = True
    is_active = False

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        self.calls += 1
        return ConnectorResult(
            source_name=self.name,
            query_ref=f"mock://ip/{value}",
            raw_payload={"ip": value, "ports": [443]},
            facts=[f"Observed port 443 open on {value}."],
            entities=[(EntityType.IP, value, {"open_ports": [443]})],
        )


def test_llm_context_telemetry_and_cache_prefix_split() -> None:
    seen_system_prompts: list[str] = []

    def _fake_transport(model: str, system_prompt: str, messages: list[dict[str, str]], temp: float):
        seen_system_prompts.append(system_prompt)
        return ("OK", 120, 30)

    router = LLMRouter(
        config=LLMRouterConfig(planner_model="ollama/qwen2.5:14b"),
        transport_override=_fake_transport,
    )

    static_sys = "STATIC_PREFIX_RULES: Stay strictly grounded in [F#] receipts."
    r1 = router.complete(static_sys, "Analyze IP 45.133.1.10", system_dynamic_tail="TURN1_HINT: check TLS")
    r2 = router.complete(static_sys, "Analyze IP 45.133.1.10", system_dynamic_tail="TURN1_HINT: check TLS")
    r3 = router.complete(static_sys, "Analyze IP 45.133.1.11", system_dynamic_tail="TURN2_HINT: check pDNS")

    assert r1.from_cache is False
    assert r2.from_cache is True
    assert r3.from_cache is False
    assert len(seen_system_prompts) == 2
    assert seen_system_prompts[0].startswith(static_sys)
    assert "TURN1_HINT" in seen_system_prompts[0]
    assert "TURN2_HINT" in seen_system_prompts[1]

    summary = router.telemetry.summary()
    assert summary["total_calls"] == 3
    assert summary["cache_hits"] == 1
    assert summary["total_sys_static_bytes"] == 3 * len(static_sys.encode("utf-8"))
    assert summary["total_sys_dynamic_bytes"] > 0
    assert summary["total_user_bytes"] > 0
    shares = summary["pro_rata_shares"]
    assert abs((shares["sys_static_pct"] + shares["sys_dynamic_pct"] + shares["user_pct"]) - 100.0) < 0.2


def test_osint_ttl_cache_respects_tlp_red_bypass_and_async_batch_dispatch(tmp_path: Path) -> None:
    cache = OSINTTTLResponseCache(tmp_path / "osint_cache.db", default_ttl_seconds=300)
    conn = _CountingOSINTConnector()
    try:
        # Noise profiles sanity & Retry-After honoring
        q_prof = get_noise_profile("quiet")
        assert q_prof.compute_delay(0.0, retry_after_header="7") == 7.0
        assert get_noise_profile("aggressive").max_concurrency > q_prof.max_concurrency

        # Async batch dispatch populates cache on first run, hits cache on second run
        dispatcher = AsyncConnectorDispatcher(noise_profile="balanced", cache=cache)
        tasks = [
            DispatchTask(conn, EntityType.IP, "45.133.1.42"),
            DispatchTask(conn, EntityType.IP, "45.133.1.43"),
        ]
        out1 = asyncio.run(
            dispatcher.execute_batch(investigation_id="inv-1", tasks=tasks, tlp=TLPLevel.CLEAR, pap=PAPMode.PASSIVE_ONLY)
        )
        assert len(out1) == 2
        assert all(o.result is not None and o.receipt is not None and not o.from_cache for o in out1)
        assert conn.calls == 2

        out2 = asyncio.run(
            dispatcher.execute_batch(investigation_id="inv-1", tasks=tasks, tlp=TLPLevel.CLEAR, pap=PAPMode.PASSIVE_ONLY)
        )
        assert len(out2) == 2
        assert all(o.from_cache is True and o.receipt is not None for o in out2)
        assert conn.calls == 2  # Zero extra live network calls!

        # TLP:RED and TLP:AMBER+STRICT MUST strictly bypass disk cache read & write!
        sample_res = out1[0].result
        assert sample_res is not None
        assert cache.put("mock_osint", EntityType.IP, "45.133.1.99", sample_res, tlp=TLPLevel.RED) is False
        assert cache.get("mock_osint", EntityType.IP, "45.133.1.42", tlp=TLPLevel.RED) is None
        assert cache.get("mock_osint", EntityType.IP, "45.133.1.42", tlp=TLPLevel.AMBER_STRICT) is None
        assert cache.stats()["tlp_bypasses"] >= 3

        # Verify KermionEngine integrates osint_cache transparently without hitting live connector again
        store = DualGraphStore(":memory:")
        try:
            engine = KermionEngine(store=store, connectors=[conn], osint_cache=cache)
            inv = engine.start_investigation(
                title="Cached Engine Case",
                objective="Verify engine reuses warm SQLite TTL cache.",
                seed_type=EntityType.IP,
                seed_value="45.133.1.42",
                tlp_level=TLPLevel.CLEAR,
                max_hops=1,
            )
            summary = engine.run_autonomous_loop(inv.id)
            assert summary.receipts_count >= 1
            assert conn.calls == 2  # Served cleanly from disk cache!
        finally:
            store.close()
    finally:
        cache.close()
