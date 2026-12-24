"""Tests for Sprint 19 (v0.6.0 — Goal 3):
  - CF-087: First-Class UNC Intrusion-Set Lifecycle + Weighted Diamond Overlap + Anti-Conflation Gate
  - CF-088: Expanded Vendor-Babel Canonical Alias Graph with Non-Transitive Scope Notes
  - CF-089: Living Actor Profile Semantic Diffing ('Git Diff for Threat Actors')
  - Track G: Synthetic Vendor UNC Clustering Benchmark (100% Precision, 0% False Merge Rate)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner
import pytest

from kermion.aliases import AliasResolver
from kermion.cli import main as cli_main
from kermion.clusters import UNCClusterManager
from kermion.evals import run_unc_clustering_benchmark
from kermion.mcp_server import KermionMCPServer
from kermion.models import TLPLevel
from kermion.sidecar import SidecarInvestigationKernel
from kermion.storage import DualGraphStore


def _rpc(server: KermionMCPServer, method: str, params: dict[str, Any] | None = None, req_id: int = 1) -> dict[str, Any]:
    resp = server.handle_request({"jsonrpc": "2.0", "id": req_id, "method": method, "params": params or {}})
    assert resp is not None and "result" in resp, f"Unexpected RPC response: {resp}"
    return resp["result"]


def _call_tool(server: KermionMCPServer, name: str, args: dict[str, Any]) -> dict[str, Any]:
    res = _rpc(server, "tools/call", {"name": name, "arguments": args})
    assert not res.get("isError"), f"Tool {name} failed: {res}"
    return json.loads(res["content"][0]["text"])


def test_track_g_unc_clustering_benchmark_100pct_precision_zero_false_merges() -> None:
    rep = run_unc_clustering_benchmark()
    assert rep.pairs_total == 12
    assert rep.valid_merge_precision == 1.0, rep.to_markdown()
    assert rep.valid_merge_recall == 1.0, rep.to_markdown()
    assert rep.false_merge_rate == 0.0, rep.to_markdown()
    assert rep.exact_accuracy == 1.0
    assert "Track G" in rep.to_markdown()


def test_cf087_and_cf089_unc_lifecycle_merge_split_graduate_and_semantic_diff() -> None:
    store = DualGraphStore(":memory:")
    try:
        kernel = SidecarInvestigationKernel(store)
        mgr = UNCClusterManager(store)

        inv1 = kernel.open_investigation(
            title="Telecom Edge Intrusion Q1",
            objective="Investigate BRICKSTORM edge backdoor targeting telecom carrier",
            seed_value="45.133.1.10",
            tlp_level=TLPLevel.AMBER,
        )["investigation_id"]
        kernel.record_evidence(
            investigation_id=inv1,
            source_name="gtig_ti",
            provider_family="gtig",
            admiralty_reliability="A",
            network_zone="internal",
            facts=["Observed BRICKSTORM backdoor with custom TLS cert and dedicated C2 45.133.1.10."],
            entities=[
                {"entity_type": "ip", "value": "45.133.1.10"},
                {"entity_type": "asn", "value": "AS64512"},
                {"entity_type": "certificate", "value": "a1b2c3d4e5f60708090a"},
                {"entity_type": "malware", "value": "BRICKSTORM"},
                {"entity_type": "attack_pattern", "value": "T1505.003"},
                {"entity_type": "cve", "value": "CVE-2026-41001"},
            ],
        )

        inv2 = kernel.open_investigation(
            title="Government Appliance Intrusion Q2",
            objective="Investigate follow-on BRICKSTORM targeting ministry VPN",
            seed_value="91.215.85.55",
            tlp_level=TLPLevel.AMBER,
        )["investigation_id"]
        kernel.record_evidence(
            investigation_id=inv2,
            source_name="gtig_ti",
            provider_family="gtig",
            admiralty_reliability="A",
            network_zone="internal",
            facts=["Rotated to new C2 IP 91.215.85.55 and AS64555 while reusing BRICKSTORM and same TLS cert."],
            entities=[
                {"entity_type": "ip", "value": "91.215.85.55"},
                {"entity_type": "asn", "value": "AS64555"},
                {"entity_type": "certificate", "value": "a1b2c3d4e5f60708090a"},
                {"entity_type": "malware", "value": "BRICKSTORM"},
                {"entity_type": "attack_pattern", "value": "T1505.003"},
                {"entity_type": "attack_pattern", "value": "T1572"},
            ],
        )

        # Unrelated commodity Cobalt Strike case (must be blocked from merging!)
        inv3 = kernel.open_investigation(
            title="Unrelated Crimeware CS",
            objective="Commodity cracked Cobalt Strike beacon",
            seed_value="45.133.1.99",
            tlp_level=TLPLevel.AMBER,
        )["investigation_id"]
        kernel.record_evidence(
            investigation_id=inv3,
            source_name="siem",
            provider_family="splunk",
            admiralty_reliability="A",
            network_zone="internal",
            facts=["Cracked CS watermark 305419896."],
            entities=[
                {"entity_type": "malware", "value": "Cobalt Strike", "attributes": {"cs_watermark": "305419896"}},
                {"entity_type": "attack_pattern", "value": "T1059.001"},
            ],
        )

        c1 = mgr.create_cluster(cluster_code="UNC-5221A", summary="Edge cluster 1", motivation="Espionage", investigation_ids=[inv1])
        c2 = mgr.create_cluster(cluster_code="UNC-5221B", summary="Edge cluster 2", motivation="Espionage", investigation_ids=[inv2])
        c3 = mgr.create_cluster(cluster_code="UNC-9999", summary="Commodity CS", motivation="Financial", investigation_ids=[inv3])

        # Anti-conflation gate MUST block merging UNC-5221A with unrelated UNC-9999!
        with pytest.raises(ValueError, match="ANTI-CONFLATION GATE BLOCKED"):
            mgr.propose_cluster_merge("UNC-5221A", "UNC-9999", rationale="Bad merge", execute=True)

        # Valid merge of UNC-5221B -> UNC-5221A succeeds with SHA-256 transition receipt!
        m_res = mgr.propose_cluster_merge(
            "UNC-5221A",
            "UNC-5221B",
            rationale="Corroborated custom BRICKSTORM backdoor + identical rare TLS cert",
            actor="lead_researcher",
            execute=True,
        )
        assert m_res["executed"] is True
        assert m_res["overlap"]["merge_eligible"] is True
        assert len(m_res["transition"]["evidence_sha256"]) == 64
        assert store.get_unc_cluster("UNC-5221B")["status"] == "merged"  # type: ignore[index]

        # Living Actor Semantic Diff (CF-089): captures new IP/ASN/TTP/sector & retired Q1 IP/ASN/CVE!
        diff = mgr.diff_cluster_evolution("UNC-5221A", baseline_case_ids=[inv1], current_case_ids=[inv2])
        assert diff.has_changes is True
        assert any(x["value"] == "91.215.85.55" for x in diff.added["dedicated_ips"])
        assert any(x["value"] == "45.133.1.10" for x in diff.retired["dedicated_ips"])
        assert any(x["value"] == "AS64555" for x in diff.added["dedicated_asns"])
        assert any(x["value"] == "T1572" for x in diff.added["ttps"])
        assert any(x["value"] == "government" for x in diff.added["sectors"])
        assert "Git" in diff.to_markdown() or "Semantic Diff" in diff.to_markdown()

        # Graduate UNC-5221A -> APT-99 (requires >=2 corroborated cases!)
        grad = mgr.graduate_cluster(
            "UNC-5221A",
            graduated_name="APT-99",
            rationale="Two corroborated espionage campaigns with shared BRICKSTORM & cert lineage.",
            actor="attribution_board",
        )
        assert grad["cluster"]["status"] == "graduated"
        assert grad["cluster"]["graduated_name"] == "APT-99"

        # Split inv2 out into a child cluster UNC-5221C and verify immutable transitions + audit chain
        spl = mgr.split_cluster(
            "UNC-5221A",
            split_investigation_ids=[inv2],
            new_cluster_code="UNC-5221C",
            rationale="Split sub-operator targeting ministries",
            actor="lead_researcher",
        )
        assert spl["child_cluster"] == "UNC-5221C"
        assert spl["moved_cases"] == [inv2]
        assert spl["remaining_cases"] == [inv1]

        ok_chain, _, _ = store.verify_audit_chain()
        assert ok_chain is True
    finally:
        store.close()


def test_cf088_vendor_babel_crosswalk_preserves_scope_warnings_and_mcp_cli(tmp_path: Path) -> None:
    resolver = AliasResolver()

    # Cross-vendor lookups across GTIG, Microsoft, CrowdStrike, Unit 42, ESET & MITRE ATT&CK
    vt = resolver.translate_vendor_babel("Insidious Taurus", target_vendor="Microsoft")
    assert vt["found"] is True
    assert vt["canonical_name"] == "Volt Typhoon"
    assert vt["target_translation"]["name"] == "Volt Typhoon"
    assert vt["scope_warnings"]  # Non-transitive SOHO ORB scope warning preserved!

    sp = resolver.translate_vendor_babel("Muddled Libra", target_vendor="GTIG")
    assert sp["found"] is True
    assert sp["canonical_name"] == "Scattered Spider"
    assert "UNC3944" in sp["target_translation"]["name"]

    sw = resolver.translate_vendor_babel("Seashell Blizzard", target_vendor="CrowdStrike")
    assert sw["found"] is True
    assert sw["target_translation"]["name"] == "VOODOO BEAR"

    # MCP + BM25 discovery under lean 11-tool sidecar
    db_path = tmp_path / "sprint19.db"
    store = DualGraphStore(db_path)
    try:
        srv = KermionMCPServer(store=store, tlp_max=TLPLevel.AMBER, sidecar_only=True, toolset="sidecar")
        assert len(_rpc(srv, "tools/list")["tools"]) == 11

        disc = _call_tool(srv, "discover_kermion_tools", {"query": "unc cluster merge graduate diff vendor alias", "top_k": 5})
        names = [m["name"] for m in disc["matches"]]
        assert "manage_unc_cluster" in names
        assert "translate_vendor_alias" in names

        tr = _call_tool(srv, "translate_vendor_alias", {"name": "Octo Tempest", "target_vendor": "CrowdStrike"})
        assert tr["canonical_name"] == "Scattered Spider"
        assert tr["target_translation"]["name"] == "SCATTERED SPIDER"

        created = _call_tool(srv, "manage_unc_cluster", {"action": "create", "cluster_code": "UNC-7001", "summary": "Test"})
        assert created["cluster_code"] == "UNC-7001"
        listed = _call_tool(srv, "manage_unc_cluster", {"action": "list"})
        assert listed["count"] == 1
    finally:
        store.close()

    runner = CliRunner()
    r_alias = runner.invoke(cli_main, ["vendor-alias", "Brass Typhoon", "--vendor", "CrowdStrike"])
    assert r_alias.exit_code == 0 and "WICKED PANDA" in r_alias.output

    r_eval = runner.invoke(cli_main, ["eval", "--track", "unc_clustering", "--format", "json"])
    assert r_eval.exit_code == 0
    payload = json.loads(r_eval.output)
    assert payload["valid_merge_precision"] == 1.0 and payload["false_merge_rate"] == 0.0
