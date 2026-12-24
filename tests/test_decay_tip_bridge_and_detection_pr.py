"""Tests for Sprint 18 (v0.5.5 — Goal 2B):
  - CF-084: Deterministic IOC Decay, Aging & Sighting Engine
  - CF-085: Bidirectional OpenCTI (STIX 2.1 / GraphQL) & MISP (Event + Warninglist) Bridge
  - CF-086: 1-Call Detection-as-Code & Hunting PR Packager
  - Remaining 4 Evergreen Class-Level Playbooks + Expanded 2024-2026 Threat Registry
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner
import pytest

from kermion.cli import main as cli_main
from kermion.decay import IOCDecayEngine
from kermion.detections import DetectionPRPackager
from kermion.integrations import OpenCTIMISPBridge
from kermion.mcp_server import KermionMCPServer
from kermion.models import EntityType, TLPLevel
from kermion.sidecar import SidecarInvestigationKernel
from kermion.storage import DualGraphStore
from kermion.tradecraft import TradecraftPlaybookLibrary


def _rpc(server: KermionMCPServer, method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    resp = server.handle_request({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
    assert resp is not None and "result" in resp, f"Unexpected RPC response: {resp}"
    return resp["result"]


def _call_tool(server: KermionMCPServer, name: str, args: dict[str, Any]) -> dict[str, Any]:
    res = _rpc(server, "tools/call", {"name": name, "arguments": args})
    assert not res.get("isError"), f"Tool {name} failed: {res}"
    return json.loads(res["content"][0]["text"])


def _seed_rich_case(store: DualGraphStore, *, tlp: TLPLevel = TLPLevel.AMBER) -> str:
    kernel = SidecarInvestigationKernel(store)
    opened = kernel.open_investigation(
        title="Lumma ClickFix Campaign Alpha",
        objective="Track active C2 infrastructure and emit validated detections.",
        seed_value="c2-alpha-gate.top",
        tlp_level=tlp,
    )
    inv_id = opened["investigation_id"]
    kernel.record_evidence(
        investigation_id=inv_id,
        source_name="internal_siem",
        provider_family="splunk",
        admiralty_reliability="A",
        network_zone="internal",
        tlp_level=tlp,
        facts=[
            "Endpoint executed ClickFix mshta cradle contacting c2-alpha-gate.top and 45.133.1.99.",
            "Secondary VPS relay observed on Hetzner AS24940 IP 95.216.10.22.",
        ],
        entities=[
            {"entity_type": "domain", "value": "c2-alpha-gate.top", "disposition": "confirmed_ioc"},
            {"entity_type": "ip", "value": "45.133.1.99", "disposition": "confirmed_ioc"},
            {
                "entity_type": "ip",
                "value": "95.216.10.22",
                "disposition": "confirmed_ioc",
                "attributes": {"asn": "AS24940", "org": "Hetzner Online GmbH"},
            },
            {"entity_type": "url", "value": "https://c2-alpha-gate.top/stage.hta", "disposition": "confirmed_ioc"},
            {"entity_type": "sha256", "value": "b" * 64, "disposition": "confirmed_ioc"},
            {"entity_type": "attack_pattern", "value": "T1204.004", "disposition": "confirmed_ioc"},
            {"entity_type": "attack_pattern", "value": "T1059.001", "disposition": "confirmed_ioc"},
            {"entity_type": "malware", "value": "LummaC2", "disposition": "confirmed_ioc"},
            # Hygiene trap: Cloudflare CDN IP must NEVER enter active blocklists or TIP pushes
            {"entity_type": "ip", "value": "104.16.132.229", "disposition": "confirmed_ioc"},
        ],
        relationships=[
            {
                "source_type": "domain",
                "source_value": "c2-alpha-gate.top",
                "rel_type": "resolves_to",
                "target_type": "ip",
                "target_value": "45.133.1.99",
            },
            {
                "source_type": "malware",
                "source_value": "LummaC2",
                "rel_type": "uses_technique",
                "target_type": "attack_pattern",
                "target_value": "T1204.004",
            },
        ],
    )
    return inv_id


def test_cf084_ioc_decay_curves_sighting_refresh_and_fp_instant_revocation() -> None:
    store = DualGraphStore(":memory:")
    try:
        inv_id = _seed_rich_case(store)
        decay = IOCDecayEngine()
        t0 = datetime.now(timezone.utc)

        # Day 0: fresh indicators active, Cloudflare CDN excluded by Pivot Hygiene, TTPs persistent
        wl_d0 = decay.compile_watchlist(store, inv_id, active_only=True, min_score=60.0, as_of_utc=t0)
        active_vals_d0 = {a.canonical_value for a in wl_d0.active_indicators}
        assert "c2-alpha-gate.top" in active_vals_d0
        assert "45.133.1.99" in active_vals_d0
        assert "95.216.10.22" in active_vals_d0
        assert "b" * 64 in active_vals_d0
        assert "104.16.132.229" not in active_vals_d0  # Cloudflare CDN excluded
        assert any(h.canonical_value == "104.16.132.229" for h in wl_d0.suppressed_hygiene)
        assert {"T1204.004", "T1059.001"}.issubset({p.canonical_value for p in wl_d0.persistent_knowledge})
        csv_out = wl_d0.to_siem_csv()
        assert "c2-alpha-gate.top" in csv_out and "104.16.132.229" not in csv_out

        # Day +20: Ephemeral VPS IP (7d half-life, 14d TTL) & URL (7d half-life, 14d TTL) MUST expire;
        # Standard IP (14d half-life -> score ~37 < 60) drops from high-score blocklist;
        # Domain (30d half-life -> ~63 >= 60) and SHA-256 (365d half-life -> ~96) remain active!
        t20 = t0 + timedelta(days=20)
        wl_d20 = decay.compile_watchlist(store, inv_id, active_only=True, min_score=60.0, as_of_utc=t20)
        active_vals_d20 = {a.canonical_value for a in wl_d20.active_indicators}
        assert "95.216.10.22" not in active_vals_d20
        assert "https://c2-alpha-gate.top/stage.hta" not in active_vals_d20
        assert "45.133.1.99" not in active_vals_d20
        assert "c2-alpha-gate.top" in active_vals_d20
        assert "b" * 64 in active_vals_d20

        # Positive sighting on 45.133.1.99 at Day +19 refreshes TTL & brings score back above 90!
        decay.record_sighting(
            store,
            investigation_id=inv_id,
            entity_type=EntityType.IP,
            value="45.133.1.99",
            sighting_type="positive",
            source_name="crowdstrike_edr",
            observed_at=(t0 + timedelta(days=19)).isoformat(),
            as_of_utc=t20,
        )
        wl_d20_refreshed = decay.compile_watchlist(store, inv_id, active_only=True, min_score=60.0, as_of_utc=t20)
        assert "45.133.1.99" in {a.canonical_value for a in wl_d20_refreshed.active_indicators}

        # Day +1000: ALL technical IOCs expired, while behavioral ATT&CK TTPs & Malware families persist forever!
        t1000 = t0 + timedelta(days=1000)
        wl_d1000 = decay.compile_watchlist(store, inv_id, active_only=True, min_score=60.0, as_of_utc=t1000)
        assert wl_d1000.active_blocklist_count == 0
        assert {"T1204.004", "T1059.001", "LummaC2"}.issubset({p.canonical_value for p in wl_d1000.persistent_knowledge})

        # Instant False-Positive revocation on c2-alpha-gate.top!
        fp_res = decay.record_sighting(
            store,
            investigation_id=inv_id,
            entity_type=EntityType.DOMAIN,
            value="c2-alpha-gate.top",
            sighting_type="false_positive",
            source_name="soc_tier2",
            note="Confirmed sinkholed/benign partner test domain",
            observed_at=(t0 + timedelta(hours=1)).isoformat(),
            as_of_utc=t0 + timedelta(hours=2),
        )
        assert fp_res["updated_decay"]["status"] == "revoked_fp"
        assert fp_res["updated_decay"]["decay_score"] == 0.0
        assert fp_res["updated_decay"]["active_for_blocking"] is False

        # Automated OSINT positive sighting later MUST NOT silently resurrect an analyst-revoked FP!
        auto_res = decay.record_sighting(
            store,
            investigation_id=inv_id,
            entity_type=EntityType.DOMAIN,
            value="c2-alpha-gate.top",
            sighting_type="positive",
            source_name="automated_osint_feed",
            observed_at=(t0 + timedelta(hours=3)).isoformat(),
            as_of_utc=t0 + timedelta(hours=4),
        )
        assert auto_res["updated_decay"]["status"] == "revoked_fp"
        assert auto_res["updated_decay"]["decay_score"] == 0.0

        # Only explicit analyst `reconfirm` can lift FP revocation!
        reconf_res = decay.record_sighting(
            store,
            investigation_id=inv_id,
            entity_type=EntityType.DOMAIN,
            value="c2-alpha-gate.top",
            sighting_type="reconfirm",
            source_name="lead_cti_analyst",
            note="Re-verified active C2 beacon payload",
            observed_at=(t0 + timedelta(hours=5)).isoformat(),
            as_of_utc=t0 + timedelta(hours=6),
        )
        assert reconf_res["updated_decay"]["status"] == "active"
        assert reconf_res["updated_decay"]["decay_score"] >= 90.0

        ok_chain, _, _ = store.verify_audit_chain()
        assert ok_chain is True
    finally:
        store.close()


def test_cf085_opencti_and_misp_bidirectional_roundtrip_warninglists_and_tlp_guards(tmp_path: Path) -> None:
    store_src = DualGraphStore(":memory:")
    store_dst = DualGraphStore(":memory:")
    try:
        inv_src = _seed_rich_case(store_src, tlp=TLPLevel.AMBER)
        decay = IOCDecayEngine()
        bridge = OpenCTIMISPBridge(decay_engine=decay)

        # Record a positive sighting on 45.133.1.99 and an FP revocation on 95.216.10.22
        decay.record_sighting(
            store_src,
            investigation_id=inv_src,
            entity_type=EntityType.IP,
            value="45.133.1.99",
            sighting_type="positive",
            source_name="siem_correlator",
        )
        decay.record_sighting(
            store_src,
            investigation_id=inv_src,
            entity_type=EntityType.IP,
            value="95.216.10.22",
            sighting_type="false_positive",
            source_name="soc_analyst",
            note="Shared benign Hetzner tenant",
        )

        # Custom MISP warninglist blocking a noisy domain
        wl_file = tmp_path / "custom_warninglist.json"
        wl_file.write_text(
            json.dumps({"name": "corp_partner_allowlist", "list": ["c2-alpha-gate.top"]}),
            encoding="utf-8",
        )

        # 1. Bell-LaPadula Push Guard MUST block pushing AMBER investigation to CLEAR TIP!
        with pytest.raises(PermissionError, match="BELL-LAPADULA"):
            bridge.push_opencti_stix_bundle(store_src, inv_src, target_tlp=TLPLevel.CLEAR)
        with pytest.raises(PermissionError, match="BELL-LAPADULA"):
            bridge.push_misp_event(store_src, inv_src, target_tlp=TLPLevel.GREEN)

        # 2. OpenCTI Push (with warninglist) -> blocks Cloudflare CDN, warninglist domain, and FP-revoked VPS IP!
        push_octi_wl = bridge.push_opencti_stix_bundle(
            store_src, inv_src, target_tlp=TLPLevel.AMBER, warninglist_paths=[wl_file]
        )
        assert any("c2-alpha-gate.top" in h["entity"] for h in push_octi_wl.skipped_hygiene)
        assert any("104.16.132.229" in h["entity"] for h in push_octi_wl.skipped_hygiene)
        assert any("95.216.10.22" in f["entity"] for f in push_octi_wl.skipped_revoked_fp)

        # 3. Clean OpenCTI Push -> Pull lossless round-trip into fresh DualGraphStore!
        push_octi = bridge.push_opencti_stix_bundle(store_src, inv_src, target_tlp=TLPLevel.AMBER)
        assert push_octi.exported_indicators >= 3
        assert push_octi.exported_sightings >= 1
        assert push_octi.exported_relationships >= 1

        stix_objs = push_octi.payload["objects"]
        ind_objs = [o for o in stix_objs if o.get("type") == "indicator"]
        assert all("valid_until" in o and "x_opencti_score" in o for o in ind_objs)

        dst_kernel = SidecarInvestigationKernel(store_dst)
        inv_dst_octi = dst_kernel.open_investigation(
            title="Imported OpenCTI Case",
            objective="Verify lossless OpenCTI STIX 2.1 round-trip",
            seed_value="45.133.1.99",
            tlp_level=TLPLevel.AMBER,
        )["investigation_id"]

        pull_octi = bridge.pull_opencti_stix_bundle(store_dst, inv_dst_octi, push_octi.payload)
        assert pull_octi.entities_imported >= 5
        assert pull_octi.relationships_imported >= 1
        assert pull_octi.sightings_imported >= 1
        dst_vals = {e.canonical_value for e in store_dst.get_investigation_entities(inv_dst_octi)}
        assert {"45.133.1.99", "c2-alpha-gate.top", "b" * 64, "T1204.004", "LummaC2"}.issubset(dst_vals)
        assert "104.16.132.229" not in dst_vals
        assert "95.216.10.22" not in dst_vals

        # 4. MISP Push -> Pull lossless round-trip + Galaxy ATT&CK + Sightings!
        push_misp = bridge.push_misp_event(store_src, inv_src, target_tlp=TLPLevel.AMBER)
        assert push_misp.exported_indicators >= 3
        assert push_misp.exported_sightings >= 1
        ev_tags = [t["name"] for t in push_misp.payload["Event"]["Tag"]]
        assert "tlp:amber" in ev_tags
        assert any("T1204.004" in t for t in ev_tags)

        inv_dst_misp = dst_kernel.open_investigation(
            title="Imported MISP Case",
            objective="Verify lossless MISP Event round-trip",
            seed_value="45.133.1.99",
            tlp_level=TLPLevel.AMBER,
        )["investigation_id"]
        pull_misp = bridge.pull_misp_event(store_dst, inv_dst_misp, push_misp.payload)
        assert pull_misp.entities_imported >= 5
        assert pull_misp.sightings_imported >= 1
        misp_dst_vals = {e.canonical_value for e in store_dst.get_investigation_entities(inv_dst_misp)}
        assert {"45.133.1.99", "c2-alpha-gate.top", "T1204.004", "LummaC2"}.issubset(misp_dst_vals)

        # 5. OpenCTI GraphQL contract test (mock HTTP transport) + revoked=true handling + SSRF/TLP:RED guard!
        def _mock_gql(url: str, headers: dict[str, str], body: dict[str, Any] | None) -> dict[str, Any]:
            assert "Authorization" in headers and body is not None
            return {
                "data": {
                    "indicators": {
                        "edges": [
                            {
                                "node": {
                                    "standard_id": "indicator--11111111-1111-4111-8111-111111111111",
                                    "pattern": "[ipv4-addr:value = '198.51.100.77']",
                                    "valid_from": "2026-12-20T00:00:00Z",
                                    "revoked": True,
                                    "x_opencti_score": 80,
                                    "x_opencti_detection": True,
                                    "description": "Revoked upstream indicator",
                                }
                            }
                        ]
                    }
                }
            }

        gql_pull = bridge.pull_opencti_graphql(
            store_dst,
            inv_dst_octi,
            endpoint_url="https://opencti.corp.internal/graphql",
            api_token="secret-test-token",
            search_term="198.51.100.77",
            http_post=_mock_gql,
        )
        assert gql_pull.revoked_indicators_flagged == 1
        rev_ent = store_dst.get_entity_by_value(EntityType.IP, "198.51.100.77")
        assert rev_ent is not None
        rev_assess = decay.evaluate_entity(rev_ent, store_dst.get_entity_sightings(rev_ent.id))
        assert rev_assess.status == "expired"
        assert rev_assess.active_for_blocking is False

        # SSRF metadata block & TLP:RED external block
        with pytest.raises(ValueError, match="SSRF BLOCKED"):
            bridge.pull_opencti_graphql(
                store_dst,
                inv_dst_octi,
                endpoint_url="http://169.254.169.254/latest/meta-data",
                api_token="tok",
                search_term="x",
                http_post=_mock_gql,
            )

        red_inv = dst_kernel.open_investigation(
            title="TLP RED Secret Case",
            objective="Ensure no external TIP egress under TLP:RED",
            seed_value="10.99.0.1",
            tlp_level=TLPLevel.RED,
            allow_internal_seed=True,
        )["investigation_id"]
        with pytest.raises(PermissionError, match="TLP:RED"):
            bridge.pull_opencti_graphql(
                store_dst,
                red_inv,
                endpoint_url="https://public-opencti.example.org/graphql",
                api_token="tok",
                search_term="x",
                http_post=_mock_gql,
            )
    finally:
        store_src.close()
        store_dst.close()


def test_cf086_detection_pr_packager_goodware_fp_gate_and_decay_filtering(tmp_path: Path) -> None:
    store = DualGraphStore(":memory:")
    try:
        inv_id = _seed_rich_case(store, tlp=TLPLevel.AMBER)
        decay = IOCDecayEngine()
        # Revoke 95.216.10.22 as FP so it MUST NOT appear in generated Sigma/YARA PR rules!
        decay.record_sighting(
            store,
            investigation_id=inv_id,
            entity_type=EntityType.IP,
            value="95.216.10.22",
            sighting_type="false_positive",
            source_name="soc_tier2",
        )

        # Build clean PR bundle into disk directory
        pr_dir = tmp_path / "detection_pr_pack"
        packager = DetectionPRPackager(decay_engine=decay)
        res = packager.build_pr_bundle(
            store,
            inv_id,
            out_dir=pr_dir,
            min_decay_score=60.0,
            available_telemetry={"sysmon_eid_1", "dns_query"},
        )
        assert res.pr_ready is True, f"Unexpected blocking reasons: {res.blocking_reasons}"
        assert res.suppressed_fp_count == 1
        assert res.suppressed_hygiene_count >= 1
        assert len(res.sigma_artifacts) >= 4  # DNS + Network IP + T1204.004 + T1059.001
        assert all(sa.valid and sa.unit_test_passed and sa.negative_false_positives == 0 for sa in res.sigma_artifacts)
        assert any(sa.stp_level >= 3 for sa in res.sigma_artifacts)
        assert res.yara_valid is True
        assert res.hunt_cards_count >= 2

        # Verify revoked FP IP & Cloudflare CDN NEVER leaked into any generated Sigma/YARA file!
        all_rule_blob = "\n".join(v for k, v in res.files.items() if k.startswith("rules/"))
        assert "c2-alpha-gate.top" in all_rule_blob
        assert "45.133.1.99" in all_rule_blob
        assert "95.216.10.22" not in all_rule_blob
        assert "104.16.132.229" not in all_rule_blob

        # Verify files & SHA-256 manifest written to disk
        assert (pr_dir / "PR_DESCRIPTION.md").is_file()
        assert (pr_dir / "manifest.json").is_file()
        assert (pr_dir / "queries" / "sentinel_kql.kql").is_file()
        assert (pr_dir / "queries" / "splunk_spl.txt").is_file()
        assert (pr_dir / "hunting" / "peak_hunt_cards.md").is_file()
        assert (pr_dir / "hunting" / "atomic_red_team.yml").is_file()
        assert (pr_dir / "coverage" / "dettect_3d_gaps.md").is_file()

        # Goodware FP Gate MUST fail loudly (pr_ready=False) if an IOC collides with a benign file!
        bad_gw_dir = tmp_path / "goodware_collision"
        bad_gw_dir.mkdir()
        (bad_gw_dir / "benign_agent.bin").write_bytes(b"Internal corporate binary contacting c2-alpha-gate.top legitimately")
        res_fp = packager.build_pr_bundle(store, inv_id, goodware_corpus_dir=bad_gw_dir)
        assert res_fp.pr_ready is False
        assert res_fp.yara_valid is False
        assert res_fp.yara_goodware_fp_hits
    finally:
        store.close()


def test_remaining_4_evergreen_playbooks_and_expanded_registry() -> None:
    lib = TradecraftPlaybookLibrary()
    all_pbs = lib.list_playbooks()
    assert len(all_pbs) == 8

    new_classes = (
        "ransomware_and_iab_extortion",
        "software_supply_chain_and_cicd",
        "cloud_saas_identity_intrusion",
        "frontier_ai_and_agent_misuse",
    )
    for cid in new_classes:
        pb = lib.get_playbook(cid, as_of_utc=datetime(2026, 12, 24, tzinfo=timezone.utc))
        assert pb["class_id"] == cid
        assert len(pb["ordered_steps"]) >= 5
        assert len(pb["high_signal_pivots"]) >= 3
        assert len(pb["pivot_traps_to_avoid"]) >= 3
        assert len(pb["starter_ach_hypotheses"]) == 3
        assert any(h["is_devils_advocate"] for h in pb["starter_ach_hypotheses"])
        assert len(pb["linked_malware_families"]) >= 1
        assert all(f["stale_intel_warning"] is False for f in pb["linked_malware_families"])

    # Verify lookup for new ransomware / supply-chain / SaaS / Frontier AI entries
    assert lib.lookup_malware_family("Akira")[0]["family_id"] == "akira_ransomware"
    assert lib.lookup_malware_family("RansomHub")[0]["family_id"] == "ransomhub"
    assert lib.lookup_malware_family("OIDC")[0]["family_id"] == "cicd_oidc_supply_chain_kit"
    assert lib.lookup_malware_family("Scattered Spider")[0]["family_id"] == "saas_identity_extortion_tradecraft"
    assert lib.lookup_malware_family("Sybil")[0]["family_id"] == "adversarial_ai_sybil_and_mcp_abuse"


def test_mcp_v2_sprint18_tools_bm25_discovery_and_cli_smoke(tmp_path: Path) -> None:
    db_path = tmp_path / "sprint18_mcp.db"
    store = DualGraphStore(db_path)
    try:
        inv_id = _seed_rich_case(store, tlp=TLPLevel.AMBER)
        srv = KermionMCPServer(store=store, tlp_max=TLPLevel.AMBER, sidecar_only=True, toolset="sidecar")

        # Lean sidecar MUST still stay at exactly 11 tools, while BM25 discovers all 5 new Sprint 18 tools!
        lean = _rpc(srv, "tools/list")["tools"]
        assert len(lean) == 11

        disc_decay = _call_tool(srv, "discover_kermion_tools", {"query": "ioc decay valid_until sighting false_positive", "top_k": 5})
        assert "evaluate_ioc_decay" in [m["name"] for m in disc_decay["matches"]]
        assert "record_ioc_sighting" in [m["name"] for m in disc_decay["matches"]]

        disc_tip = _call_tool(srv, "discover_kermion_tools", {"query": "opencti misp warninglist stix push pull", "top_k": 5})
        assert "sync_tip_push" in [m["name"] for m in disc_tip["matches"]]
        assert "sync_tip_pull" in [m["name"] for m in disc_tip["matches"]]

        disc_pr = _call_tool(srv, "discover_kermion_tools", {"query": "detection pr sigma yara kql hunt card", "top_k": 5})
        assert "export_detection_pr_bundle" in [m["name"] for m in disc_pr["matches"]]

        # Execute all 5 new MCP tools directly
        sight_out = _call_tool(
            srv,
            "record_ioc_sighting",
            {
                "investigation_id": inv_id,
                "entity_type": "ip",
                "value": "95.216.10.22",
                "sighting_type": "false_positive",
                "note": "FP VPS neighbor",
            },
        )
        assert sight_out["updated_decay"]["status"] == "revoked_fp"

        wl_out = _call_tool(srv, "evaluate_ioc_decay", {"investigation_id": inv_id, "include_csv": True})
        assert wl_out["counts"]["revoked_fp"] == 1
        assert "c2-alpha-gate.top" in wl_out["siem_csv"]

        misp_path = tmp_path / "exported_misp.json"
        push_out = _call_tool(
            srv,
            "sync_tip_push",
            {"investigation_id": inv_id, "platform": "misp", "out_path": str(misp_path)},
        )
        assert misp_path.is_file()
        assert push_out["exported_indicators"] >= 3

        pull_out = _call_tool(
            srv,
            "sync_tip_pull",
            {"investigation_id": inv_id, "platform": "auto", "file_path": str(misp_path)},
        )
        assert pull_out["platform"] == "misp"
        assert pull_out["entities_imported"] >= 3

        pr_dir = tmp_path / "mcp_pr_out"
        pr_out = _call_tool(
            srv,
            "export_detection_pr_bundle",
            {"investigation_id": inv_id, "out_dir": str(pr_dir)},
        )
        assert pr_out["pr_ready"] is True
        assert (pr_dir / "PR_DESCRIPTION.md").is_file()
    finally:
        store.close()

    # CLI smoke test across the new Sprint 18 commands
    runner = CliRunner()
    r1 = runner.invoke(cli_main, ["decay-watchlist", inv_id, "--db", str(db_path), "--csv"])
    assert r1.exit_code == 0 and "c2-alpha-gate.top" in r1.output

    r2 = runner.invoke(
        cli_main,
        ["tip-push", inv_id, "--db", str(db_path), "--platform", "opencti", "--out", str(tmp_path / "cli_octi.json")],
    )
    assert r2.exit_code == 0 and (tmp_path / "cli_octi.json").is_file()

    r3 = runner.invoke(
        cli_main,
        ["export-detection-pr", inv_id, "--db", str(db_path), "--out-dir", str(tmp_path / "cli_pr")],
    )
    assert r3.exit_code == 0 and (tmp_path / "cli_pr" / "PR_DESCRIPTION.md").is_file()
