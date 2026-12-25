"""Sprint 23 (v1.0.0 — Goal 5C / CF-095 & CF-068): Enterprise Demo & v1.0.0 Release Integrity Tests."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import kermion
from kermion.mcp_server import SERVER_INFO, TOOL_DEFINITIONS


REPO_ROOT = Path(__file__).resolve().parent.parent


def test_enterprise_sidecar_demo_runs_all_9_stages_cleanly(tmp_path: Path) -> None:
    """The flagship offline Enterprise Sidecar Demo must execute all 9 stages with zero leaks and 100/100 lint."""
    demo_path = REPO_ROOT / "examples" / "enterprise_sidecar_demo.py"
    assert demo_path.exists()
    spec = importlib.util.spec_from_file_location("kermion_enterprise_demo", demo_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    summary = mod.run_enterprise_demo(work_dir=tmp_path / "demo_run", verbose=False)
    assert summary["stage1_proxy"]["bell_lapadula_b64_exfil_blocked"] is True
    assert summary["stage1_proxy"]["json_bloat_compaction_ratio"] >= 0.90
    assert summary["stage2_telemetry"]["adapter_detected"] == "zeek_suricata_eve"
    assert "partner-cdn-status.example" in summary["stage3_decay"]["fp_revoked_domains"]
    assert summary["stage4_unc_cluster"]["vendor_babel_canonical"] == "UNC5221"
    assert summary["stage5_org_and_dual_brief"]["exposure_verdict"] == "EXPOSED"
    assert summary["stage5_org_and_dual_brief"]["ciso_lint_score"] == 100
    assert summary["stage5_org_and_dual_brief"]["ciso_raw_ioc_count"] == 0
    assert summary["stage5_org_and_dual_brief"]["soc_lint_score"] == 100
    assert summary["stage6_nis2_redactor"]["residual_leak_check_passed"] is True
    assert summary["stage7_detection_pr"]["pr_ready"] is True
    assert summary["stage7_detection_pr"]["suppressed_fp_count"] >= 1
    assert summary["stage8_ai_gateway"]["gateway_policy_gate_passed"] is True
    assert summary["stage8_ai_gateway"]["blue_team_hard_negative_fpr"] == 0.0
    assert summary["stage9_bundle_and_audit"]["zip_verified"] is True
    assert summary["stage9_bundle_and_audit"]["audit_chain_verified"] is True


def test_v1_release_manifests_docs_and_roadmap_consistency() -> None:
    """Verify synchronized v1.0.0 version metadata, plugin manifests, and practitioner release docs."""
    assert kermion.__version__ == "1.0.0"
    assert SERVER_INFO["version"] == "1.0.0"
    assert len(TOOL_DEFINITIONS) == 49

    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert 'version = "1.0.0"' in pyproject

    claude_plugin = json.loads((REPO_ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert claude_plugin["version"] == "1.0.0"

    gemini_ext = json.loads((REPO_ROOT / "gemini-extension.json").read_text(encoding="utf-8"))
    assert gemini_ext["version"] == "1.0.0"

    backlog = json.loads((REPO_ROOT / "roadmap" / "backlog.json").read_text(encoding="utf-8"))
    assert backlog["version"] == "1.0.0"
    items_by_id = {item["id"]: item for item in backlog["items"]}
    for cf_id in ("CF-068", "CF-084", "CF-085", "CF-086", "CF-087", "CF-088", "CF-089", "CF-090", "CF-091", "CF-092", "CF-093", "CF-094", "CF-095"):
        assert items_by_id[cf_id]["status"] == "done", f"{cf_id} must be marked done in backlog.json"

    for doc_rel in ("docs/ENTERPRISE_DEMO.md", "docs/CONTRIBUTING_PACKS.md"):
        p = REPO_ROOT / doc_rel
        assert p.exists() and p.stat().st_size > 500
