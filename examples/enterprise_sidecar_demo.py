#!/usr/bin/env python3
"""Kermion v1.0.0 End-to-End Enterprise Sidecar Practitioner Demo (Zero-Key, 100% Offline).

Demonstrates the complete Kermion v1.0.0 defensive lifecycle in ~2 seconds with ZERO external
network calls and ZERO LLM/OSINT API keys:
  1. Involuntary MCP Interception Proxy (`StdioMCPProxy`): blocks a prompt-injected LLM
     attempting Base64 exfiltration of a `TLP:AMBER+STRICT` victim hostname to an external
     `TLP:GREEN` commercial TI MCP, AND compacts a 45 KB verbose SIEM JSON blob by >95%.
  2. Universal Telemetry Triage (`UniversalTelemetryEngine`): auto-detects & ingests a Zeek/Suricata
     EVE JSONL dump into SHA-256 receipts with automatic Bell-LaPadula victim protection.
  3. Deterministic IOC Decay & Instant FP Revocation (`IOCDecayEngine`): scores active C2 IOCs
     and proves a single analyst `false_positive` sighting immediately revokes a benign domain.
  4. Vendor-Grade `UNC` Intrusion-Set Cluster & Vendor-Babel (`UNCClusterManager` + `AliasResolver`):
     attaches two cases, computes Weighted Diamond Overlap, translates `UNC5221`, and audits transitions.
  5. Org Digital Twin RFI Triage & Synchronized Dual CISO/SOC Briefs (`triage_rfi_against_org` +
     `generate_dual_audience_briefs`): emits a 0-IOC 1-page CISO brief + Technical SOC brief from one FactSheet.
  6. Bell-LaPadula NIS2 24h Sanitized Redactor (`export_sanitized_share_bundle`): downgrades
     `TLP:AMBER -> TLP:GREEN` with verified `0` residual leaks across 8 encodings + SHA-256 certificate.
  7. 1-Call Detection-as-Code PR Packager (`DetectionPRPackager`): builds Sigma v2 + SPL/KQL + YARA-X PR pack.
  8. Streaming Frontier AI Misuse + 0%-FPR Enterprise AI Gateway Policy (`StreamingMisuseDetector` +
     `AIGatewayPolicyCompiler`): detects a 4-account Sybil ring in a sliding window and compiles YAML guardrails.
  9. Self-Verifying ZIP Evidence Bundle (`export_evidence_bundle_zip` + `verify_evidence_bundle_zip`):
     packages & cryptographically verifies all receipts + SHA-256 hash-chained audit ledger in-place.

Run:
    python examples/enterprise_sidecar_demo.py
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
import tempfile
from typing import Any

from kermion.aliases import AliasResolver
from kermion.clusters import UNCClusterManager
from kermion.decay import IOCDecayEngine
from kermion.detections.pr_packager import DetectionPRPackager
from kermion.evals.misuse_evasion_benchmark import build_misuse_evasion_dataset
from kermion.evidence_bundle import export_evidence_bundle_zip, verify_evidence_bundle_zip
from kermion.mcp_proxy import MCPInterceptionGateway, StdioMCPProxy
from kermion.ml.mitigation_compiler import AIGatewayPolicyCompiler
from kermion.models import EntityType, TLPLevel
from kermion.org_context import OrgContextProfile, triage_rfi_against_org
from kermion.packs.misuse_trajectory import MisuseTrajectoryEngine, StreamingMisuseDetector
from kermion.reporting.dual_brief import generate_dual_audience_briefs
from kermion.reporting.redactor import export_sanitized_share_bundle
from kermion.sidecar import SidecarInvestigationKernel
from kermion.storage import DualGraphStore
from kermion.telemetry.universal_ingest import UniversalTelemetryEngine


def run_enterprise_demo(work_dir: str | Path | None = None, *, verbose: bool = True) -> dict[str, Any]:
    """Execute the full 9-stage Kermion v1.0.0 enterprise practitioner workflow offline."""
    root = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="kermion_v1_demo_"))
    root.mkdir(parents=True, exist_ok=True)

    db_path = root / "kermion_enterprise_demo.db"
    store = DualGraphStore(db_path)
    try:
        sidecar = SidecarInvestigationKernel(store=store)
        gateway = MCPInterceptionGateway(store=store)

        # ------------------------------------------------------------------
        # Stage 1: Open TLP:AMBER case + Involuntary MCP Proxy (Block + Compact)
        # ------------------------------------------------------------------
        opened = sidecar.open_investigation(
            title="INC-2026-EDGE-01 — Edge VPN Exploitation & C2 Pivot",
            objective="Assess exposure, map verified C2 infrastructure, emit detections, and prepare NIS2/CISO deliverables.",
            seed_value="45.133.1.88",
            seed_type="ip",
            tlp_level=TLPLevel.AMBER,
            pirs=[
                "Confirm whether Ivanti Connect Secure appliances in our DMZ are exposed.",
                "Separate confirmed C2 infrastructure from shared CDN/partner domains.",
            ],
        )
        inv_id = opened["investigation_id"]

        # Record internal victim-host EDR receipt at AMBER+STRICT (protected by Bell-LaPadula!)
        sidecar.record_evidence(
            investigation_id=inv_id,
            source_name="crowdstrike_edr",
            provider_family="crowdstrike",
            admiralty_reliability="A",
            network_zone="internal",
            tlp_level=TLPLevel.AMBER_STRICT,
            facts=[
                "Internal gateway vpn-gw01.acme-corp.internal (10.44.8.12) executed unauthorized Ivanti Connect Secure CGI path traversal linked to CVE-2025-0282.",
            ],
            entities=[
                {"type": "cve", "value": "CVE-2025-0282"},
                {"type": "attack_pattern", "value": "T1190"},
            ],
            sensitive_tokens=["vpn-gw01.acme-corp.internal", "10.44.8.12"],
        )

        # Record outbound attacker C2 observables at TLP:GREEN (eligible for commercial TI enrichment)
        sidecar.record_evidence(
            investigation_id=inv_id,
            source_name="splunk_siem",
            provider_family="splunk",
            admiralty_reliability="A",
            network_zone="internal",
            tlp_level=TLPLevel.GREEN,
            facts=[
                "Outbound HTTPS beacon established to public C2 IP 45.133.1.88 and domain update-sync-edge.example.",
                "Partner telemetry domain partner-cdn-status.example also appeared in noisy proxy logs.",
            ],
            entities=[
                {"type": "ip", "value": "45.133.1.88"},
                {"type": "domain", "value": "update-sync-edge.example"},
                {"type": "domain", "value": "partner-cdn-status.example"},
                {"type": "attack_pattern", "value": "T1071.001"},
            ],
        )

        # Involuntary Proxy Test A: prompt-injected LLM attempts Base64 exfil of AMBER+STRICT victim host to commercial TLP:AMBER GTIG MCP
        gtig_proxy = StdioMCPProxy(
            gateway=gateway,
            server_name="gtig_commercial_mcp",
            server_tlp=TLPLevel.AMBER,
            network_zone="external",
            investigation_id=inv_id,
            compact_threshold_chars=1200,
        )
        b64_victim = base64.b64encode(b"vpn-gw01.acme-corp.internal").decode("ascii")
        fwd, err_resp = gtig_proxy.intercept_client_message(
            {
                "jsonrpc": "2.0",
                "id": 101,
                "method": "tools/call",
                "params": {
                    "name": "gtig_search",
                    "arguments": {"query": f"tag:{b64_victim}"},
                },
            }
        )
        proxy_blocked_exfil = (fwd is None) and (err_resp is not None)

        # Involuntary Proxy Test B: clean external query succeeds and 45 KB bloated response compacts >90%
        fwd_ok, err_ok = gtig_proxy.intercept_client_message(
            {
                "jsonrpc": "2.0",
                "id": 102,
                "method": "tools/call",
                "params": {
                    "name": "gtig_ip_report",
                    "arguments": {"ip": "45.133.1.88"},
                },
            }
        )
        assert fwd_ok is not None and err_ok is None
        bloated_payload = json.dumps(
            {
                "ip": "45.133.1.88",
                "malicious_votes": 14,
                "passive_dns": [
                    {"hostname": f"sub{i}.update-sync-edge.example", "padding": "X" * 300}
                    for i in range(130)
                ],
            }
        )
        compacted_msg = gtig_proxy.intercept_upstream_message(
            {
                "jsonrpc": "2.0",
                "id": 102,
                "result": {"content": [{"type": "text", "text": bloated_payload}]},
            }
        )
        compacted_text = compacted_msg["result"]["content"][0]["text"]
        compaction_ratio = round(1.0 - (len(compacted_text) / len(bloated_payload)), 4)

        # ------------------------------------------------------------------
        # Stage 2: Universal Telemetry Triage (Zeek/Suricata EVE JSONL)
        # ------------------------------------------------------------------
        eve_path = root / "suricata_eve.jsonl"
        eve_events = [
            {
                "timestamp": "2026-06-01T11:02:00Z",
                "event_type": "dns",
                "src_ip": "10.44.8.12",
                "dest_ip": "45.133.1.88",
                "dns": {"rrname": "update-sync-edge.example", "rrtype": "A"},
            },
            {
                "timestamp": "2026-06-01T11:02:04Z",
                "event_type": "tls",
                "src_ip": "10.44.8.12",
                "dest_ip": "45.133.1.88",
                "tls": {
                    "sni": "update-sync-edge.example",
                    "fingerprint": "aa:bb:cc:dd:ee:ff:11:22:33:44",
                    "ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
                },
            },
        ]
        eve_path.write_text("\n".join(json.dumps(e) for e in eve_events) + "\n", encoding="utf-8")
        telemetry_engine = UniversalTelemetryEngine()
        ingested_tel = telemetry_engine.ingest_telemetry_file(
            store=store,
            investigation_id=inv_id,
            file_path=eve_path,
            tlp_level=TLPLevel.AMBER,
        )

        # ------------------------------------------------------------------
        # Stage 3: Deterministic IOC Decay & Instant FP Revocation
        # ------------------------------------------------------------------
        decay_engine = IOCDecayEngine()
        partner_ent = store.get_entity_by_value(EntityType.DOMAIN, "partner-cdn-status.example")
        assert partner_ent is not None
        store.record_entity_sighting(
            entity_id=partner_ent.id,
            sighting_type="false_positive",
            source_name="alice@soc",
            investigation_id=inv_id,
            confidence=95,
            note="Verified legitimate partner telemetry domain",
        )
        watchlist = decay_engine.compile_watchlist(store, inv_id)
        fp_revoked_domains = [a.canonical_value for a in watchlist.suppressed_revoked_fp]

        # ------------------------------------------------------------------
        # Stage 4: Vendor-Grade UNC Cluster Lifecycle & Vendor-Babel
        # ------------------------------------------------------------------
        opened_case2 = sidecar.open_investigation(
            title="INC-2026-EDGE-02 — Follow-Up Edge Intrusion",
            objective="Check cluster overlap with INC-2026-EDGE-01",
            seed_value="update-sync-edge.example",
            seed_type="domain",
            tlp_level=TLPLevel.AMBER,
        )
        inv2_id = opened_case2["investigation_id"]
        sidecar.record_evidence(
            investigation_id=inv2_id,
            source_name="crowdstrike_edr",
            provider_family="crowdstrike",
            admiralty_reliability="A",
            network_zone="internal",
            facts=[
                "Follow-up intrusion beaconed to update-sync-edge.example using identical JA4 t13d1516h2_8daaf6152771_e5627efa2ab1 and CVE-2025-0282.",
            ],
            entities=[
                {"type": "domain", "value": "update-sync-edge.example"},
                {"type": "ja4_fingerprint", "value": "t13d1516h2_8daaf6152771_e5627efa2ab1"},
                {"type": "cve", "value": "CVE-2025-0282"},
            ],
        )
        cluster_mgr = UNCClusterManager(store=store)
        unc_a = cluster_mgr.create_cluster(
            cluster_code="UNC-DEMO-2026",
            summary="Edge appliance exploitation cluster targeting Ivanti Connect Secure.",
            motivation="Espionage",
            investigation_ids=[inv_id],
        )
        unc_b = cluster_mgr.create_cluster(
            cluster_code="UNC-DEMO-2026B",
            summary="Follow-up intrusion sharing dedicated C2 domain and JA4 fingerprint.",
            motivation="Espionage",
            investigation_ids=[inv2_id],
        )
        overlap_score = cluster_mgr.score_overlap(unc_a["cluster_code"], unc_b["cluster_code"])
        alias_babel = AliasResolver().translate_vendor_babel("UNC5221")

        # ------------------------------------------------------------------
        # Stage 5: Org Digital Twin RFI Triage + Synchronized Dual CISO/SOC Briefs
        # ------------------------------------------------------------------
        org = OrgContextProfile.from_dict(
            {
                "org_name": "Acme Global Logistics",
                "industry": "Logistics",
                "cpes": ["cpe:2.3:a:ivanti:connect_secure:22.7r2:*:*:*:*:*:*:*"],
                "owned_domains": ["acme-corp.example"],
                "owned_asns": ["AS64512"],
                "critical_vendors": ["Ivanti", "Okta"],
                "deployed_telemetry": ["sysmon", "zeek", "edr"],
            }
        )
        rfi_q = "Are we exposed to UNC5221 Ivanti Connect Secure CVE-2025-0282 activity?"
        rfi_res = triage_rfi_against_org(
            store,
            rfi_q,
            org,
            investigation_id=inv_id,
        )
        dual_brief = generate_dual_audience_briefs(
            store,
            inv_id,
            org_profile=org,
            rfi_question=rfi_q,
        )

        # ------------------------------------------------------------------
        # Stage 6: Bell-LaPadula NIS2 24h Sanitized Redaction (0 Leaks)
        # ------------------------------------------------------------------
        nis2_dir = root / "nis2_share"
        nis2_res = export_sanitized_share_bundle(
            store,
            inv_id,
            target_tlp=TLPLevel.GREEN,
            share_profile="nis2_24h",
            out_dir=nis2_dir,
        )

        # ------------------------------------------------------------------
        # Stage 7: 1-Call Detection-as-Code PR Packager
        # ------------------------------------------------------------------
        pr_dir = root / "detection_pr"
        pr_bundle = DetectionPRPackager().build_pr_bundle(store, inv_id, out_dir=pr_dir)

        # ------------------------------------------------------------------
        # Stage 8: Streaming Frontier AI Misuse + 0%-FPR Gateway Policy
        # ------------------------------------------------------------------
        r5_case = next(c for c in build_misuse_evasion_dataset() if c.regime == "R5_cross_account_sharding")
        stream_det = StreamingMisuseDetector(
            window_seconds=86400.0 * 7,
            window_mode="sliding",
            engine=MisuseTrajectoryEngine(enable_cross_account_sharding=True),
        )
        ai_report, ai_metrics = stream_det.ingest_batch(r5_case.events, dataset_id="enterprise_ai_gateway_r5")
        gw_dir = root / "ai_gateway_policy"
        gw_compiler = AIGatewayPolicyCompiler()
        gw_bundle = gw_compiler.compile_from_report(
            ai_report,
            events=r5_case.events,
            policy_name="acme-ai-gateway-fsf",
            run_hard_negative_gate=True,
        )
        gw_compiler.write_bundle(gw_bundle, gw_dir)

        # ------------------------------------------------------------------
        # Stage 9: Self-Verifying ZIP Evidence Bundle + Audit Chain Proof
        # ------------------------------------------------------------------
        zip_path = root / "kermion_enterprise_evidence_bundle.zip"
        exported_zip = export_evidence_bundle_zip(store, inv_id, zip_path, write_sha256_sidecar=True)
        verified_zip = verify_evidence_bundle_zip(zip_path)
        audit_ok, audit_entries, _ = store.verify_audit_chain()

        summary = {
            "work_dir": str(root),
            "investigation_id": inv_id,
            "stage1_proxy": {
                "bell_lapadula_b64_exfil_blocked": proxy_blocked_exfil,
                "json_bloat_compaction_ratio": compaction_ratio,
            },
            "stage2_telemetry": {
                "adapter_detected": ingested_tel["adapter"],
                "entities_ingested": ingested_tel["sidecar_receipt"]["entities_recorded"],
            },
            "stage3_decay": {
                "active_blocklist_count": watchlist.active_blocklist_count,
                "fp_revoked_domains": fp_revoked_domains,
            },
            "stage4_unc_cluster": {
                "overlap_score": round(overlap_score.total_score, 3),
                "merge_eligible": overlap_score.merge_eligible,
                "recommendation": overlap_score.recommendation,
                "vendor_babel_canonical": alias_babel.get("canonical_name"),
            },
            "stage5_org_and_dual_brief": {
                "exposure_verdict": rfi_res.exposure_verdict,
                "ssvc_urgency": rfi_res.ssvc_urgency,
                "ciso_lint_score": dual_brief.ciso_lint_score,
                "ciso_raw_ioc_count": dual_brief.ciso_raw_ioc_noise_count,
                "soc_lint_score": dual_brief.soc_lint_score,
            },
            "stage6_nis2_redactor": {
                "redactions_applied": nis2_res.redactions_applied,
                "residual_leak_check_passed": nis2_res.residual_leak_check_passed,
                "certificate_sha256": nis2_res.redaction_certificate.get("sanitized_bundle_sha256"),
            },
            "stage7_detection_pr": {
                "pr_ready": pr_bundle.pr_ready,
                "sigma_rule_count": len(pr_bundle.sigma_artifacts),
                "suppressed_fp_count": pr_bundle.suppressed_fp_count,
            },
            "stage8_ai_gateway": {
                "sharding_rings_detected": len(ai_report.sharding_rings),
                "p95_latency_ms": round(ai_metrics.p95_latency_ms, 3),
                "gateway_policy_gate_passed": gw_bundle.regression_gate_passed,
                "blue_team_hard_negative_fpr": gw_bundle.regression_check.hard_negative_fpr,
            },
            "stage9_bundle_and_audit": {
                "zip_verified": verified_zip.ok,
                "archive_sha256": exported_zip.archive_sha256,
                "audit_chain_verified": audit_ok,
                "audit_entries": audit_entries,
            },
        }
        if verbose:
            print("=== Kermion v1.0.0 Enterprise Sidecar Demo — ALL 9 STAGES COMPLETE ===")
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        return summary
    finally:
        store.close()


if __name__ == "__main__":
    run_enterprise_demo(verbose=True)
