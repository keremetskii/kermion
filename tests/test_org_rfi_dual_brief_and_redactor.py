"""Tests for Sprint 20 (v0.7.0 — Goal 4):
  - CF-090: Sidecar RFI Intake & Org Digital Twin Exposure Engine (`triage_rfi_against_org`)
  - CF-091: Dual-Audience Synchronized Deliverables (1-Page CISO Brief + Technical SOC Brief)
  - CF-092: Bell-LaPadula TLP Downgrade & Regulatory Sharing Redactor (ISAC + NIS2 24h/72h)
"""

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

from click.testing import CliRunner

from kermion.cli import main as cli_main
from kermion.mcp_server import KermionMCPServer
from kermion.models import TLPLevel
from kermion.org_context import OrgContextProfile, triage_rfi_against_org
from kermion.reporting.dual_brief import generate_dual_audience_briefs
from kermion.reporting.redactor import export_sanitized_share_bundle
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


def _build_org_profile() -> OrgContextProfile:
    return OrgContextProfile.from_dict(
        {
            "org_name": "Acme Financial Group",
            "industry_verticals": ["financial_services"],
            "geographies": ["EU", "US"],
            "domains": ["acmefin.example"],
            "brand_keywords": ["acmefin"],
            "asns": ["AS64599"],
            "software_stack_cpes": ["cpe:2.3:a:ivanti:connect_secure:22.7:*:*:*:*:*:*:*"],
            "critical_vendors": ["snowflake", "okta"],
            "crown_jewels": ["Core SWIFT Gateway", "Entra ID Global Admin"],
            "available_telemetry": ["sysmon_eid_1"],
            "pirs": ["Track active exploitation of Ivanti edge appliances and SSO phishing."],
        }
    )


def _seed_internal_amber_case(store: DualGraphStore) -> str:
    kernel = SidecarInvestigationKernel(store)
    inv_id = kernel.open_investigation(
        title="UNC5221 Ivanti Edge Appliance Exploitation",
        objective="Assess exploitation of CVE-2026-41001 on Ivanti Connect Secure affecting core banking gateway",
        seed_value="45.133.1.88",
        tlp_level=TLPLevel.AMBER,
    )["investigation_id"]
    b64_host = base64.b64encode(b"swift-gw-01.acmefin.internal").decode("ascii")
    kernel.record_evidence(
        investigation_id=inv_id,
        source_name="splunk_siem",
        provider_family="splunk",
        admiralty_reliability="A",
        network_zone="internal",
        tlp_level=TLPLevel.AMBER,
        facts=[
            f"Victim host swift-gw-01.acmefin.internal (10.42.8.15, b64={b64_host}) connected to attacker IP 45.133.1.88.",
            "CISA KEV CVE-2026-41001 exploited on Ivanti Connect Secure with T1059.001 PowerShell drop; cfo.smith@acmefin.example alerted.",
        ],
        entities=[
            {"entity_type": "ip", "value": "45.133.1.88", "disposition": "confirmed_ioc"},
            {"entity_type": "domain", "value": "login-acmefin-sso.top", "disposition": "confirmed_ioc"},
            {"entity_type": "cve", "value": "CVE-2026-41001", "attributes": {"in_cisa_kev": True, "cvss": 9.8, "epss": 0.92}},
            {"entity_type": "attack_pattern", "value": "T1059.001"},
            {"entity_type": "intrusion_set", "value": "UNC5221"},
        ],
        sensitive_tokens=["swift-gw-01.acmefin.internal", "cfo.smith@acmefin.example", "INC-998811"],
    )
    return inv_id


def test_cf090_org_twin_rfi_triage_exposed_not_exposed_and_unknown() -> None:
    store = DualGraphStore(":memory:")
    try:
        inv_id = _seed_internal_amber_case(store)
        org = _build_org_profile()

        # 1. Exposed case (matches Ivanti CPE + lookalike brand domain + KEV CVE -> SSVC Act + DeTT&CT gap!)
        res_exp = triage_rfi_against_org(store, "Does UNC5221 / CVE-2026-41001 affect us?", org)
        assert res_exp.exposure_verdict == "EXPOSED"
        assert res_exp.ssvc_urgency == "Act"
        assert res_exp.direct_hits["tech_stack_cpes"]
        assert res_exp.direct_hits["domains_or_brands"]
        assert res_exp.detection_blind_spots  # missing windows_powershell_4104 + no existing rules!
        assert len(res_exp.structured_pirs) >= 3

        # 2. Unrelated org with populated inventory -> NOT_EXPOSED
        unrelated_org = OrgContextProfile(
            org_name="Bakery Co",
            industry="Retail",
            domains=["freshbread.example"],
            tech_stack_cpes=["cpe:2.3:a:wordpress:wordpress:6.5:*:*:*:*:*:*:*"],
            critical_vendors=["stripe"],
        )
        res_not = triage_rfi_against_org(store, "Does CVE-2026-41001 affect us?", unrelated_org, investigation_id=inv_id)
        assert res_not.exposure_verdict == "NOT_EXPOSED"

        # 3. Unknown RFI topic -> UNKNOWN (strict epistemic honesty!)
        res_unk = triage_rfi_against_org(store, "Are we exposed to FictionalCosmicSpider999?", org)
        assert res_unk.exposure_verdict == "UNKNOWN"
    finally:
        store.close()


def test_cf091_dual_audience_ciso_and_soc_briefs_zero_ciso_ioc_noise(tmp_path: Path) -> None:
    store = DualGraphStore(":memory:")
    try:
        inv_id = _seed_internal_amber_case(store)
        org = _build_org_profile()

        # Optional custom house style JSON
        hs = tmp_path / "house_style.json"
        hs.write_text(json.dumps({"profile_id": "acme_exec", "name": "Acme CISO Style", "max_bluf_words": 90}), encoding="utf-8")

        res = generate_dual_audience_briefs(store, inv_id, org_profile=org, house_style_path=hs)
        assert res.exposure_verdict == "EXPOSED"
        assert res.ssvc_urgency == "Act"
        assert res.ciso_raw_ioc_noise_count == 0
        assert "45.133.1.88" not in res.ciso_brief_md
        assert "24 hours" in res.ciso_brief_md
        assert "45[.]133[.]1[.]88" in res.soc_brief_md or "login-acmefin-sso[.]top" in res.soc_brief_md
        assert res.ciso_lint_passed is True and res.soc_lint_passed is True
        assert res.house_style_applied == "Acme CISO Style"
    finally:
        store.close()


def test_cf092_tlp_downgrade_redactor_nis2_and_mcp_cli(tmp_path: Path) -> None:
    db_path = tmp_path / "sprint20.db"
    store = DualGraphStore(db_path)
    try:
        inv_id = _seed_internal_amber_case(store)

        # Downgrade AMBER -> CLEAR for NIS2 24h Early Warning & verify 0 victim leaks across plaintext + Base64 + RFC1918!
        out_dir = tmp_path / "nis2_24h_pack"
        res_sh = export_sanitized_share_bundle(
            store,
            inv_id,
            target_tlp=TLPLevel.CLEAR,
            share_profile="nis2_24h",
            out_dir=out_dir,
        )
        assert res_sh.residual_leak_check_passed is True
        assert res_sh.redaction_certificate["residual_leaks_found"] == 0
        assert res_sh.redactions_applied >= 3
        blob = json.dumps(res_sh.sanitized_payload) + res_sh.sanitized_brief_md
        assert "swift-gw-01" not in blob
        assert "10.42.8.15" not in blob
        assert "cfo.smith@acmefin.example" not in blob
        assert base64.b64encode(b"swift-gw-01.acmefin.internal").decode("ascii") not in blob
        assert (out_dir / "redaction_certificate.json").is_file()
        assert (out_dir / "nis2_24h.json").is_file()

        # Verify MCP v2 tools & BM25 discovery under lean 11-tool sidecar
        srv = KermionMCPServer(store=store, tlp_max=TLPLevel.AMBER, sidecar_only=True, toolset="sidecar")
        assert len(_rpc(srv, "tools/list")["tools"]) == 11

        disc = _call_tool(srv, "discover_kermion_tools", {"query": "rfi org exposure ciso dual brief nis2 redaction", "top_k": 5})
        names = [m["name"] for m in disc["matches"]]
        assert "triage_rfi_against_org" in names
        assert "export_sanitized_share_bundle" in names

        org_path = tmp_path / "org.json"
        org_path.write_text(
            json.dumps(
                {
                    "org_name": "Acme Financial Group",
                    "domains": ["acmefin.example"],
                    "brand_keywords": ["acmefin"],
                    "software_stack_cpes": ["cpe:2.3:a:ivanti:connect_secure:22.7:*:*:*:*:*:*:*"],
                }
            ),
            encoding="utf-8",
        )
        t_out = _call_tool(srv, "triage_rfi_against_org", {"question": "Does CVE-2026-41001 affect us?", "org_profile_path": str(org_path)})
        assert t_out["exposure_verdict"] == "EXPOSED"

        b_out = _call_tool(srv, "generate_dual_audience_brief", {"investigation_id": inv_id, "org_profile_path": str(org_path)})
        assert b_out["ciso_raw_ioc_noise_count"] == 0

        s_out = _call_tool(srv, "export_sanitized_share_bundle", {"investigation_id": inv_id, "target_tlp": "GREEN", "share_profile": "nis2_72h"})
        assert s_out["residual_leak_check_passed"] is True
    finally:
        store.close()

    runner = CliRunner()
    r1 = runner.invoke(cli_main, ["triage-rfi", "Does CVE-2026-41001 affect us?", "--org-profile", str(org_path), "--db", str(db_path)])
    assert r1.exit_code == 0 and "EXPOSED" in r1.output

    r2 = runner.invoke(cli_main, ["export-sanitized-share", inv_id, "--db", str(db_path), "--profile", "nis2_24h", "--target-tlp", "CLEAR"])
    assert r2.exit_code == 0 and '"residual_leak_check_passed": true' in r2.output
