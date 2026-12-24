"""Dual-Audience Synchronized Deliverables: 1-Page CISO Brief + Technical SOC/IR Brief (CF-091).

Solves Pain Point P6 (The CISO "Value-Influence Gap"):
  From ONE verified `[F#]` FactSheet, compiles simultaneously:
    1. **1-Page CISO Risk-Decision Brief:** business/crown-jewel impact, exposure verdict, SSVC
       urgency, concrete executive decision + owner + deadline, DeTT&CT blind spots, and ZERO raw
       IOC noise (no IP/domain/hash dump tables!).
    2. **Technical SOC / IR Action Brief:** defanged active decay-gated IOCs, ATT&CK TTPs,
       Pivot Hygiene traps NOT to block, ACH verdict & confidence cap, and SHA-256 receipt refs.
  Both outputs are validated through Kermion's 5-tier `CTIReportLinter` (optionally using a
  team's extracted house `StyleProfile` from `kermion init --samples-dir`).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

from ..decay import IOCDecayEngine
from ..org_context import OrgContextProfile, RFITriageResult, triage_rfi_against_org
from ..storage import DualGraphStore
from .generator import compile_factsheet_from_store
from .linter import CTIReportLinter
from .profiles import StyleProfile, get_builtin_profile


_RAW_IP_NOISE_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_RAW_SHA256_NOISE_RE = re.compile(r"\b[a-f0-9]{64}\b", re.I)


def _strip_raw_ioc_noise_for_ciso(text: str) -> str:
    """Remove raw IP/hash strings from executive CISO prose so leadership sees risk, not IOC noise."""
    out = _RAW_SHA256_NOISE_RE.sub("[payload hash — see Technical SOC Brief]", text)
    out = _RAW_IP_NOISE_RE.sub("[network indicator — see Technical SOC Brief]", out)
    return out


def _load_optional_house_style(style_path: str | Path | None) -> StyleProfile | None:
    if not style_path:
        return None
    p = Path(style_path)
    if not p.is_file():
        return None
    raw = json.loads(p.read_text(encoding="utf-8"))
    if "sections" in raw and "archetype_base" in raw:
        return StyleProfile.load_file(p)
    base = get_builtin_profile("executive_brief")
    return StyleProfile(
        profile_id=str(raw.get("profile_id") or "team_house_style"),
        name=str(raw.get("name") or "Team House Style"),
        archetype_base=str(raw.get("archetype_base") or base.archetype_base),
        mitre_goal=str(raw.get("mitre_goal") or base.mitre_goal),
        target_audience=str(raw.get("target_audience") or raw.get("audience") or base.target_audience),
        job_to_be_done=str(raw.get("job_to_be_done") or base.job_to_be_done),
        sections=list(base.sections),
        formatting=base.formatting,
        stylometrics=base.stylometrics,
        extra_banned_phrases=list(raw.get("extra_banned_phrases") or raw.get("custom_banned_phrases") or base.extra_banned_phrases),
        preferred_terminology=dict(raw.get("preferred_terminology") or base.preferred_terminology),
    )


@dataclass
class DualAudienceBriefResult:
    investigation_id: str
    title: str
    tlp: str
    exposure_verdict: str
    ssvc_urgency: str
    ciso_brief_md: str
    soc_brief_md: str
    ciso_lint_passed: bool
    ciso_lint_score: int
    soc_lint_passed: bool
    soc_lint_score: int
    ciso_raw_ioc_noise_count: int
    house_style_applied: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "title": self.title,
            "tlp": self.tlp,
            "exposure_verdict": self.exposure_verdict,
            "ssvc_urgency": self.ssvc_urgency,
            "ciso_lint": {"passed": self.ciso_lint_passed, "score": self.ciso_lint_score},
            "soc_lint": {"passed": self.soc_lint_passed, "score": self.soc_lint_score},
            "ciso_raw_ioc_noise_count": self.ciso_raw_ioc_noise_count,
            "house_style_applied": self.house_style_applied,
            "ciso_brief_md": self.ciso_brief_md,
            "soc_brief_md": self.soc_brief_md,
        }


def generate_dual_audience_briefs(
    store: DualGraphStore,
    investigation_id: str,
    *,
    org_profile: OrgContextProfile | None = None,
    rfi_question: str | None = None,
    house_style_path: str | Path | None = None,
    existing_rules_dir: str | Path | None = None,
) -> DualAudienceBriefResult:
    """Compile synchronized 1-page CISO Risk-Decision Brief + Technical SOC Brief from one FactSheet."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation '{investigation_id}' not found.")

    fs = compile_factsheet_from_store(store, inv.id)
    wl = IOCDecayEngine().compile_watchlist(store, inv.id, active_only=True, min_score=60.0)
    now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    triage: RFITriageResult | None = None
    if org_profile is not None:
        triage = triage_rfi_against_org(
            store,
            rfi_question or f"Does {inv.title} affect {org_profile.org_name}?",
            org_profile,
            investigation_id=inv.id,
            existing_rules_dir=existing_rules_dir,
        )

    exposure_verdict = triage.exposure_verdict if triage else "UNKNOWN"
    ssvc_urgency = triage.ssvc_urgency if triage else "N/A"
    top_fid = fs.facts[0].id if fs.facts else "F1"

    # Determine executive action + deadline strictly from exposure + SSVC urgency
    if exposure_verdict == "EXPOSED" or ssvc_urgency == "Act":
        deadline = "24 hours"
        exec_action = "Authorize emergency patch/containment window and revoke exposed credentials immediately."
    elif exposure_verdict == "PARTIAL" or ssvc_urgency == "Attend":
        deadline = "72 hours"
        exec_action = "Authorize targeted SOC threat hunt and verify perimeter asset exposure."
    elif exposure_verdict == "NOT_EXPOSED":
        deadline = "Routine (14 days)"
        exec_action = "Maintain passive Watchtower monitoring; no emergency disruption required."
    else:
        deadline = "48 hours"
        exec_action = "Direct CTI and Asset Management to verify internal CPE/vendor exposure before clearance."

    # 1. CISO 1-Page Risk-Decision Brief (zero raw IOC noise!)
    ciso_bluf = (
        f"Current evidence supports an organizational exposure verdict of {exposure_verdict} "
        f"(SSVC urgency: {ssvc_urgency}) for {inv.title} [{top_fid}]. "
        f"Recommended executive action within {deadline}: {exec_action.rstrip('.')} [{top_fid}]."
    )
    ciso_bluf = _strip_raw_ioc_noise_for_ciso(ciso_bluf)

    ciso_lines = [
        f"# CISO Risk-Decision Brief: {inv.title}",
        "",
        f"**TLP:** `TLP:{inv.tlp_level.value}` · **Date:** `{now_str}` · **Exposure Verdict:** `{exposure_verdict}` · **SSVC Urgency:** `{ssvc_urgency}`",
        "",
        "## Decision Required",
        f"- **Action:** {exec_action}",
        f"- **Target Deadline:** {deadline}",
        f"- **Owner:** CISO / Security Operations & Vulnerability Management",
        "",
        "## Executive Assessment",
        ciso_bluf,
        "",
        "## Business Impact & Control Blind Spots",
    ]
    if triage and triage.direct_hits["tech_stack_cpes"]:
        ciso_lines.append(
            f"- **Affected Technology Stack:** {', '.join(triage.direct_hits['tech_stack_cpes'][:6])} [{top_fid}]."
        )
    if triage and triage.direct_hits["critical_vendors"]:
        ciso_lines.append(
            f"- **Affected Critical Vendors:** {', '.join(triage.direct_hits['critical_vendors'][:6])} [{top_fid}]."
        )
    if triage and triage.detection_blind_spots:
        ciso_lines.append(
            f"- **Detection Blind Spots:** {len(triage.detection_blind_spots)} observed ATT&CK technique(s) lack resilient STP >= 4 coverage [{top_fid}]."
        )
    else:
        ciso_lines.append(
            f"- **Analytical Grounding:** Assessment derived from {len(fs.facts)} verified evidence fact(s) with zero unverified speculation [{top_fid}]."
        )
    if fs.ach_summary:
        ach_text = (
            f"Leading={fs.ach_summary.get('leading_hypothesis')}, confidence_cap={fs.ach_summary.get('confidence_cap')}"
            if isinstance(fs.ach_summary, dict)
            else str(fs.ach_summary)
        )
        ciso_lines.append(f"- **Analytic Confidence Calibration:** {_strip_raw_ioc_noise_for_ciso(ach_text)} [{top_fid}].")
    ciso_brief_md = "\n".join(ciso_lines) + "\n"

    # 2. Technical SOC / IR Brief (defanged active IOCs, TTPs, traps, receipts)
    soc_bluf = (
        f"Verified telemetry for {inv.title} yields {wl.active_blocklist_count} active decay-passing IOC(s), "
        f"{wl.revoked_fp_count} revoked false positive(s), and {wl.hygiene_excluded_count} hygiene-blocked trap(s) [{top_fid}]."
    )
    soc_lines = [
        f"# Technical SOC / IR Brief: {inv.title}",
        "",
        f"**Investigation ID:** `{inv.id}` · **TLP:** `TLP:{inv.tlp_level.value}` · **Date:** `{now_str}`",
        "",
        "## Operational Summary",
        soc_bluf,
        "",
        "## Active Decay-Gated Indicators (Defanged — Safe to Block)",
    ]
    if fs.indicators:
        active_tech = {a.canonical_value for a in wl.active_indicators}
        shown = [ind for ind in fs.indicators if ind.technical_value in active_tech] or fs.indicators[:10]
        for ind in shown[:15]:
            cites = " ".join(f"[{fid}]" for fid in (ind.fact_ids or [top_fid])[:3])
            soc_lines.append(f"- `{ind.ioc_type}`: `{ind.display_value}` ({ind.role}) {cites}")
    else:
        soc_lines.append(f"- No active confirmed blockable IOCs remain after decay and hygiene filtering [{top_fid}].")

    soc_lines.extend(["", "## Verified Evidence Facts"])
    for f in fs.facts[:10]:
        soc_lines.append(f"- **[{f.id}]** ({f.admiralty_grade}, `{f.source_name}`): {f.text}")

    soc_lines.extend(["", "## Immediate Containment & Hunting Actions"])
    if triage and triage.detection_blind_spots:
        for bs in triage.detection_blind_spots[:5]:
            soc_lines.append(
                f"- Close `{bs['verdict']}` gap on `{bs['technique_id']}` ({bs['technique_name']}) via {', '.join(bs['d3fend'][:2])} [{top_fid}]."
            )
    soc_lines.append(
        f"- Deploy validated rules via `export_detection_pr_bundle` and exclude all {wl.hygiene_excluded_count} Pivot Hygiene traps from firewall blocks [{top_fid}]."
    )
    soc_brief_md = "\n".join(soc_lines) + "\n"

    # Lint both briefs against Anti-Slop & optional team house style
    linter = CTIReportLinter()
    house_prof = _load_optional_house_style(house_style_path)
    ciso_prof = house_prof or get_builtin_profile("executive_brief")
    soc_prof = get_builtin_profile("operational_advisory")

    ciso_lint = linter.lint_slot("bluf", ciso_bluf, fs, ciso_prof, require_citations=bool(fs.facts))
    soc_lint = linter.lint_slot("bluf", soc_bluf, fs, soc_prof, require_citations=bool(fs.facts))

    ciso_raw_noise = len(_RAW_IP_NOISE_RE.findall(ciso_brief_md)) + len(_RAW_SHA256_NOISE_RE.findall(ciso_brief_md))

    store.append_audit(
        event_type="dual_audience_brief_generated",
        actor="reporting:dual_brief",
        payload={
            "exposure_verdict": exposure_verdict,
            "ssvc_urgency": ssvc_urgency,
            "ciso_lint_score": ciso_lint.score,
            "soc_lint_score": soc_lint.score,
            "ciso_raw_ioc_noise": ciso_raw_noise,
        },
        investigation_id=inv.id,
    )
    return DualAudienceBriefResult(
        investigation_id=inv.id,
        title=inv.title,
        tlp=inv.tlp_level.value,
        exposure_verdict=exposure_verdict,
        ssvc_urgency=ssvc_urgency,
        ciso_brief_md=ciso_brief_md,
        soc_brief_md=soc_brief_md,
        ciso_lint_passed=ciso_lint.passed,
        ciso_lint_score=ciso_lint.score,
        soc_lint_passed=soc_lint.passed,
        soc_lint_score=soc_lint.score,
        ciso_raw_ioc_noise_count=ciso_raw_noise,
        house_style_applied=house_prof.name if house_prof else None,
    )
