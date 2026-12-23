"""Zero-Slop FactSheet Compiler & Micro-Slot Report Generator (Small-LLM Safe).

Why even a weak/small local 7B-14B LLM outputs crisp, zero-slop CTI reports here:
1. All tables, IOCs (defanged), CVEs, ATT&CK mappings, timelines, ACH matrices, and Sigma/YARA-X
   rules are rendered 100% DETERMINISTICALLY in Python — the LLM NEVER touches raw IOCs or tables.
2. Prose slots receive ONLY a tiny, slot-filtered subset of numbered `[F#]` facts + 1 golden exemplar
   + strict word/sentence budgets.
3. Every generated slot passes through the 5-tier `CTIReportLinter`; if violations occur, a targeted
   auto-repair loop retries ONLY that single slot (max 2 retries) with exact violation instructions.
4. If no LLM is connected OR a weak model still fails after retries, the generator degrades cleanly
   to a deterministic extractive bullet/prose compiler with ZERO slop and 100% citation fidelity.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Callable

from ..ach import ACHEvaluation, ACHHypothesis, LinchpinFinding
from ..exporters import export_detection_scaffolds
from ..models import EntityType, ExplorationNodeType, HygieneAction, utcnow_iso
from ..storage import DualGraphStore, SilentOverlap
from .linter import CTIReportLinter, LintReport
from .profiles import (
    FactItem,
    FactSheet,
    FactType,
    IndicatorRecord,
    RenderMode,
    SectionSlotSpec,
    StyleProfile,
)


# Callback signature for any pluggable LLM (Ollama, LiteLLM, Anthropic, OpenAI, mock)
# Receives (slot_prompt: str, slot: SectionSlotSpec, attempt: int) -> str
LLMProseCallback = Callable[[str, SectionSlotSpec, int], str]


@dataclass
class SlotAudit:
    slot_id: str
    mode: str
    attempts: int
    used_fallback: bool
    lint_report: LintReport | None = None


@dataclass
class GeneratedReport:
    profile_id: str
    markdown: str
    overall_lint_passed: bool
    overall_quality_score: int
    slot_audits: list[SlotAudit] = field(default_factory=list)


def _is_unverified_hunting_lead(entity: Any, min_hop: int) -> bool:
    """Return True if an entity is an uncorroborated speculative lead (e.g. /24 neighbor, pDNS dump, or pulse dump)."""
    if min_hop == 0:
        return False
    attrs = entity.attributes or {}
    if attrs.get("entity_disposition") != "hunting_lead":
        return False
    if attrs.get("corroborated"):
        return False
    # Independent high-signal non-OTX hits always promote a hunting lead
    if (
        int(attrs.get("vt_malicious", 0) or 0) > 0
        or int(attrs.get("malwarebazaar_hits", 0) or 0) > 0
        or int(attrs.get("threatfox_hits", 0) or 0) > 0
    ):
        return False
    # Anti-circular C3 rule: an OTX pulse hit promotes a hunting lead ONLY when it did not
    # originate solely from OTX itself (e.g. promotes a Shodan neighbor, blocks OTX-on-OTX echo).
    origin_src = str(attrs.get("source") or "").lower()
    if int(attrs.get("otx_pulse_count", 0) or 0) > 0 and not origin_src.startswith("otx_"):
        return False
    return True


def load_persisted_ach(
    store: DualGraphStore,
    investigation_id: str,
) -> ACHEvaluation | None:
    """Reconstruct the latest persisted ACHEvaluation stored on HYPOTHESIS exploration nodes."""
    hyp_nodes = store.get_exploration_nodes(investigation_id, ExplorationNodeType.HYPOTHESIS)
    for node in reversed(hyp_nodes):
        content = node.content if isinstance(node.content, dict) else {}
        ranked_full = content.get("ranked_full")
        ranked_raw = content.get("ranked")
        ranked_pairs: list[tuple[ACHHypothesis, float]] = []
        if isinstance(ranked_full, list) and ranked_full:
            for item in ranked_full:
                if not isinstance(item, dict):
                    continue
                ranked_pairs.append(
                    (
                        ACHHypothesis(
                            code=str(item.get("code", "")),
                            statement=str(item.get("statement", "")),
                            is_devils_advocate=bool(item.get("is_devils_advocate", False)),
                        ),
                        float(item.get("score", item.get("inconsistency_penalty", 0.0))),
                    )
                )
        elif isinstance(ranked_raw, list) and ranked_raw:
            for entry in ranked_raw:
                if isinstance(entry, (list, tuple)) and len(entry) >= 3:
                    ranked_pairs.append(
                        (
                            ACHHypothesis(
                                code=str(entry[0]),
                                statement=str(entry[1]),
                                is_devils_advocate=bool(entry[3]) if len(entry) >= 4 else False,
                            ),
                            float(entry[2]),
                        )
                    )
        if not ranked_pairs:
            continue
        ranked_pairs.sort(key=lambda pair: (pair[1], pair[0].code))
        margin = float(
            content.get(
                "margin",
                round(ranked_pairs[1][1] - ranked_pairs[0][1], 3) if len(ranked_pairs) > 1 else 0.0,
            )
        )
        linchpins: list[LinchpinFinding] = []
        for lp in content.get("linchpins") or []:
            if isinstance(lp, dict):
                linchpins.append(
                    LinchpinFinding(
                        evidence_id=str(lp.get("evidence_id", "")),
                        label=str(lp.get("label", "")),
                        original_winner=str(lp.get("original_winner", ranked_pairs[0][0].code)),
                        flipped_winner=str(lp.get("flipped_winner", "")),
                        explanation=str(lp.get("explanation", "")),
                    )
                )
            elif isinstance(lp, str) and lp.strip():
                linchpins.append(
                    LinchpinFinding(
                        evidence_id="persisted",
                        label="persisted",
                        original_winner=ranked_pairs[0][0].code,
                        flipped_winner="",
                        explanation=lp,
                    )
                )
        return ACHEvaluation(
            ranked_hypotheses=ranked_pairs,
            leading_hypothesis=ranked_pairs[0][0],
            diagnosticity_by_evidence={},
            low_diagnosticity_noise=[str(x) for x in (content.get("low_diagnosticity_noise") or [])],
            linchpins=linchpins,
            margin_to_runner_up=margin,
        )
    return None


def load_persisted_report_sections(
    store: DualGraphStore,
    investigation_id: str,
) -> dict[str, str]:
    """Load the latest linted host-agent prose sections stored on CLAIM exploration nodes."""
    sections: dict[str, str] = {}
    claim_nodes = store.get_exploration_nodes(investigation_id, ExplorationNodeType.CLAIM)
    for node in claim_nodes:
        content = node.content if isinstance(node.content, dict) else {}
        slot_id = str(content.get("report_slot_id") or "").strip()
        draft_text = str(content.get("draft_text") or "").strip()
        if slot_id and draft_text:
            sections[slot_id] = draft_text
    return sections


def compile_factsheet_from_store(
    store: DualGraphStore,
    investigation_id: str,
    ach: ACHEvaluation | None = None,
    overlaps: list[SilentOverlap] | None = None,
) -> FactSheet:
    """Deterministically compile Dual-Graph state into a numbered FactSheet (`[F1..Fn]`)."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")
    if ach is None:
        ach = load_persisted_ach(store, inv.id)

    entities = store.get_investigation_entities(inv.id)
    receipts = store.get_investigation_receipts(inv.id)
    retracted_map = store.get_retracted_receipts(inv.id)
    retracted_ids = set(retracted_map.keys())
    fact_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.FACT)
    hygiene_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.HYGIENE_BLOCK)
    entity_lineage = store.get_entity_fact_lineage(inv.id)
    receipt_by_id = {r.id: r for r in receipts}
    fact_node_receipt_by_id = {fn.id: fn.evidence_receipt_id for fn in fact_nodes if fn.evidence_receipt_id}

    facts: list[FactItem] = []
    node_id_to_fids: dict[str, list[str]] = {}
    receipt_id_to_fids: dict[str, list[str]] = {}
    f_idx = 1

    all_ttps = [e.canonical_value for e in entities if e.entity_type == EntityType.ATTACK_PATTERN]
    all_cves = [e.canonical_value for e in entities if e.entity_type == EntityType.CVE]
    all_clean_ent_vals = [e.canonical_value for e in entities if e.hygiene_status != HygieneAction.BLOCK]

    for fn in fact_nodes:
        # Non-monotonic belief revision: exclude FACT nodes whose receipt was retracted!
        if fn.evidence_receipt_id and fn.evidence_receipt_id in retracted_ids:
            continue
        rec = receipt_by_id.get(fn.evidence_receipt_id or "")
        for text_fact in fn.content.get("facts", []):
            fid = f"F{f_idx}"
            facts.append(
                FactItem(
                    id=fid,
                    fact_type=FactType.OBSERVED_FACT,
                    text=str(text_fact),
                    source_name=rec.source_name if rec else "dual_graph",
                    admiralty_grade=fn.admiralty_grade or "C3",
                    receipt_sha256=rec.content_sha256 if rec else "",
                    timestamp_utc=fn.created_at,
                    technique_ids=all_ttps,
                    cve_ids=all_cves,
                    entities=all_clean_ent_vals,
                )
            )
            node_id_to_fids.setdefault(fn.id, []).append(fid)
            if fn.evidence_receipt_id:
                receipt_id_to_fids.setdefault(fn.evidence_receipt_id, []).append(fid)
            f_idx += 1

    # Add ACH verdict as explicit Analytic Judgment fact with ICD 203 tie/margin calibration
    ach_dict: dict[str, Any] | None = None
    if ach and ach.leading_hypothesis:
        runner_up = ach.runner_up_hypothesis
        ach_dict = {
            "ranked": [(h.code, h.statement, h.is_devils_advocate, sc) for h, sc in ach.ranked_hypotheses],
            "leading_code": ach.leading_hypothesis.code,
            "leading_statement": ach.leading_hypothesis.statement,
            "runner_up_code": runner_up.code if runner_up else None,
            "runner_up_statement": runner_up.statement if runner_up else None,
            "runner_up_is_da": runner_up.is_devils_advocate if runner_up else False,
            "margin": ach.margin_to_runner_up,
            "is_tie": ach.is_tie,
            "confidence_cap": ach.confidence_cap,
            "linchpins": [lp.explanation for lp in ach.linchpins],
            "noise": ach.low_diagnosticity_noise,
        }
        if ach.is_tie and runner_up is not None:
            da_prefix = "Devil's Advocate " if runner_up.is_devils_advocate else ""
            ach_fact_text = (
                f"Competing hypotheses evaluation resulted in an unresolved tie (margin {ach.margin_to_runner_up}) "
                f"between {ach.leading_hypothesis.code} ({ach.leading_hypothesis.statement}) and "
                f"{da_prefix}{runner_up.code} "
                f"({runner_up.statement}); exclusive attribution remains unconfirmed and analytic confidence is capped at {ach.confidence_cap}."
            )
        elif ach.confidence_cap != "High" and runner_up is not None:
            ach_fact_text = (
                f"Competing hypotheses evaluation favored {ach.leading_hypothesis.code} "
                f"({ach.leading_hypothesis.statement}) over {runner_up.code} with a narrow margin "
                f"({ach.margin_to_runner_up}); analytic confidence is capped at {ach.confidence_cap}."
            )
        else:
            ach_fact_text = (
                f"Competing hypotheses evaluation selected {ach.leading_hypothesis.code} "
                f"({ach.leading_hypothesis.statement}) with margin {ach.margin_to_runner_up}."
            )
        facts.append(
            FactItem(
                id=f"F{f_idx}",
                fact_type=FactType.ANALYTIC_JUDGMENT,
                text=ach_fact_text,
                source_name="ach_engine",
                admiralty_grade="B2",
                technique_ids=all_ttps,
                cve_ids=all_cves,
                entities=all_clean_ent_vals,
            )
        )
        f_idx += 1

    # Add Silent Overlaps as attribution evidence facts
    overlap_dicts: list[dict[str, Any]] = []
    for ov in overlaps or []:
        overlap_dicts.append(
            {
                "entity": f"{ov.entity.entity_type.value}:{ov.entity.canonical_value}",
                "score": ov.entity.pivot_quality_score,
                "cases": ov.overlapping_titles,
            }
        )
        facts.append(
            FactItem(
                id=f"F{f_idx}",
                fact_type=FactType.ATTRIBUTION_EVIDENCE,
                text=(
                    f"Shared rare artifact {ov.entity.entity_type.value} {ov.entity.canonical_value} "
                    f"overlaps with prior investigation(s): {', '.join(ov.overlapping_titles)}."
                ),
                source_name="kermion_institutional_memory",
                admiralty_grade="A2",
                entities=[ov.entity.canonical_value],
            )
        )
        f_idx += 1

    def _resolve_entity_fact_ids(ent: Any) -> list[str]:
        found: list[str] = []
        lin = entity_lineage.get(ent.id, {})
        for nid in lin.get("node_ids", []):
            for fid in node_id_to_fids.get(nid, []):
                if fid not in found:
                    found.append(fid)
        for rid in lin.get("receipt_ids", []):
            for fid in receipt_id_to_fids.get(rid, []):
                if fid not in found:
                    found.append(fid)
        val_low = ent.canonical_value.lower()
        for f in facts:
            if f.source_name != "ach_engine" and val_low in f.text.lower() and f.id not in found:
                found.append(f.id)
        if not found and facts:
            found.append(facts[0].id)
        return found[:4]

    # Identify KEV / EPSS status from collected facts and attributes for accurate CVE prioritization
    kev_confirmed_cves: set[str] = set()
    for f in facts:
        ft_low = f.text.lower()
        if (
            f.source_name == "cisa_kev"
            and "not currently listed" not in ft_low
            and ("cisa kev hit" in ft_low or "listed in cisa kev" in ft_low or "actively exploited" in ft_low)
        ):
            for m_cve in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", f.text, re.I):
                kev_confirmed_cves.add(m_cve.upper())

    # Build 3-state IndicatorRecords separating Confirmed IOCs vs Unverified Hunting Leads
    # (excludes both BLOCK sinkholes/private IPs and REROUTE shared CDN/Cloudflare/ISP-PTR!)
    indicators: list[IndicatorRecord] = []
    hunting_leads: list[IndicatorRecord] = []
    cve_priority_meta: list[tuple[int, str, str, list[str]]] = []  # (rank, cve, role, fact_ids)

    for e in entities:
        if e.hygiene_status != HygieneAction.ALLOW:
            continue
        if e.entity_type not in (
            EntityType.IP,
            EntityType.DOMAIN,
            EntityType.URL,
            EntityType.SHA256,
            EntityType.TELEGRAM_BOT,
            EntityType.DISCORD_WEBHOOK,
            EntityType.CVE,
            EntityType.ATTACK_PATTERN,
        ):
            continue

        lin = entity_lineage.get(e.id, {})
        min_hop = int(lin.get("min_hop", 1))
        # Non-monotonic belief revision: if every receipt supporting a non-seed entity has been retracted,
        # exclude that entity from active Confirmed IOCs and Hunting Leads!
        if retracted_ids and min_hop > 0:
            supporting_rids = set(lin.get("receipt_ids", []))
            for nid in lin.get("node_ids", []):
                rid_from_node = fact_node_receipt_by_id.get(nid)
                if rid_from_node:
                    supporting_rids.add(rid_from_node)
            if supporting_rids and supporting_rids.issubset(retracted_ids):
                continue
        ent_fids = _resolve_entity_fact_ids(e)

        if e.entity_type == EntityType.CVE:
            cve_u = e.canonical_value.upper()
            in_kev = cve_u in kev_confirmed_cves or bool((e.attributes or {}).get("in_cisa_kev"))
            epss = float((e.attributes or {}).get("epss", 0.0) or 0.0)
            ctx_tag = str((e.attributes or {}).get("cve_context", ""))
            if in_kev:
                role = "kev_actively_exploited"
                rank = 0
            elif min_hop == 0 or ctx_tag == "pulse_primary" or epss >= 0.50:
                role = "primary_campaign_cve"
                rank = 1
            elif ctx_tag == "pulse_cooccurrence":
                role = "contextual_pulse_reference"
                rank = 3
            else:
                role = "observed"
                rank = 2
            cve_priority_meta.append((rank, cve_u, role, ent_fids))
            indicators.append(
                IndicatorRecord.from_raw(
                    ioc_type=e.entity_type.value,
                    value=cve_u,
                    role=role,
                    first_seen_utc=e.first_observed_at,
                    last_seen_utc=e.last_observed_at,
                    linked_ttps=all_ttps[:5],
                    fact_ids=ent_fids,
                )
            )
            continue

        if _is_unverified_hunting_lead(e, min_hop):
            lead_src = str((e.attributes or {}).get("source", "unverified_lead"))
            hunting_leads.append(
                IndicatorRecord.from_raw(
                    ioc_type=e.entity_type.value,
                    value=e.canonical_value,
                    role=f"hunting_lead ({lead_src})",
                    first_seen_utc=e.first_observed_at,
                    last_seen_utc=e.last_observed_at,
                    linked_ttps=[],
                    fact_ids=ent_fids,
                )
            )
            continue

        role = "origin_or_c2" if (e.attributes or {}).get("origin_leak_hint") else ("seed_ioc" if min_hop == 0 else "confirmed_ioc")
        indicators.append(
            IndicatorRecord.from_raw(
                ioc_type=e.entity_type.value,
                value=e.canonical_value,
                role=role,
                first_seen_utc=e.first_observed_at,
                last_seen_utc=e.last_observed_at,
                linked_ttps=all_ttps[:5],
                fact_ids=ent_fids,
            )
        )

    # Generate TTP/artifact-bound concrete mitigations with KEV/primary CVE prioritization
    mitigations: list[dict[str, str]] = []
    cve_priority_meta.sort(key=lambda t: (t[0], t[1]))
    contextual_cves: list[str] = []
    for rank, cve_u, role, _ in cve_priority_meta:
        if rank == 0:
            mitigations.append(
                {
                    "priority": "Immediate (0-72h · CISA KEV)",
                    "anchor": cve_u,
                    "action": f"Apply emergency vendor patch for CISA KEV actively exploited {cve_u} and hunt for post-exploitation persistence.",
                    "validation": f"Verify exposed port/banner scan no longer advertises vulnerable {cve_u} build and review auth logs.",
                }
            )
        elif rank <= 2 and len(mitigations) < 6:
            prio = "Immediate (0-72h)" if rank == 1 else "Short-Term (7-14d)"
            mitigations.append(
                {
                    "priority": prio,
                    "anchor": cve_u,
                    "action": f"Patch affected exposed services for {cve_u} and verify version remediation.",
                    "validation": f"Verify exposed port/banner scan no longer advertises vulnerable {cve_u} build.",
                }
            )
        else:
            contextual_cves.append(cve_u)

    if contextual_cves:
        mitigations.append(
            {
                "priority": "Contextual (Monitor)",
                "anchor": f"{len(contextual_cves)} co-mentioned CVE(s)",
                "action": f"Validate applicability of tangential community-pulse CVEs against internal asset inventory: {', '.join(contextual_cves[:8])}{'...' if len(contextual_cves) > 8 else ''}.",
                "validation": "Confirm via CMDB/SBOM whether any listed product is internet-exposed.",
            }
        )

    if any(e.entity_type == EntityType.TELEGRAM_BOT for e in entities):
        mitigations.append(
            {
                "priority": "Immediate (0-24h)",
                "anchor": "Telegram Bot Exfil / T1041",
                "action": "Block outbound Telegram Bot API (api[.]telegram[.]org) from server/workstation subnets and revoke active browser sessions.",
                "validation": "Confirm proxy/firewall blocks outbound TLS to Telegram API and verify IdP session revocation logs.",
            }
        )
    confirmed_domains = [i for i in indicators if i.ioc_type == "domain"]
    if confirmed_domains:
        mitigations.append(
            {
                "priority": "Immediate (0-24h)",
                "anchor": "DNS / Network Indicators",
                "action": "Deploy the provenance-linked DNS Sigma rule and sinkhole/block verified malicious domains in corporate DNS.",
                "validation": "Query DNS telemetry for historical hits over the past 30 days.",
            }
        )

    gaps: list[str] = []
    if not all_ttps:
        gaps.append("No host-level MITRE ATT&CK techniques confirmed; endpoint telemetry collection required.")
    if not ach:
        gaps.append("Formal ACH competing-hypothesis attribution not yet executed; adversary identity remains unattributed.")
    elif ach.is_tie and ach.runner_up_hypothesis is not None:
        gaps.append(
            f"ACH attribution tie (margin {ach.margin_to_runner_up}): {ach.leading_hypothesis.code} vs "
            f"{ach.runner_up_hypothesis.code} remains unresolved; collect endpoint/victim telemetry before exclusive attribution."
        )
    if hunting_leads:
        gaps.append(
            f"{len(hunting_leads)} uncorroborated hunting lead(s) (e.g., /24 subnet neighbors or community pulse co-occurrences) "
            "were segregated from Confirmed IOCs pending secondary corroboration."
        )
    if hygiene_nodes:
        gaps.append(
            f"{len(hygiene_nodes)} CDN/noise/sinkhole/ISP-PTR node(s) intentionally excluded by Pivot Hygiene to prevent false clustering."
        )
    if retracted_map:
        gaps.append(
            f"{len(retracted_map)} evidence receipt(s) were retracted via analyst belief revision and excluded from active facts/IOCs."
        )

    return FactSheet(
        report_id=inv.id[:8],
        title=inv.title,
        objective=inv.objective,
        tlp=inv.tlp_level.value,
        pap=inv.pap_mode.value,
        generated_utc=utcnow_iso(),
        facts=facts,
        indicators=indicators,
        hunting_leads=hunting_leads,
        intelligence_gaps=gaps,
        mitigations=mitigations,
        detections=export_detection_scaffolds(store, inv.id),
        ach_summary=ach_dict,
        silent_overlaps=overlap_dicts,
    )


class MicroSlotReportGenerator:
    """Compiles FactSheet + StyleProfile into a zero-slop CTI report with linter-gated repair."""

    def __init__(self, linter: CTIReportLinter | None = None, max_repairs: int = 2) -> None:
        self.linter = linter or CTIReportLinter()
        self.max_repairs = max_repairs

    def generate(
        self,
        factsheet: FactSheet,
        profile: StyleProfile,
        llm_callback: LLMProseCallback | None = None,
        custom_sections: dict[str, str] | None = None,
    ) -> GeneratedReport:
        parts: list[str] = []
        audits: list[SlotAudit] = []
        custom_map = {str(k).strip(): str(v).strip() for k, v in (custom_sections or {}).items() if str(v).strip()}

        if profile.formatting.tlp_banner_position in ("top", "top_and_bottom"):
            pap_bit = f" · PAP:{factsheet.pap}" if profile.formatting.include_pap else ""
            parts.append(f"> **HANDLING:** `TLP:{factsheet.tlp}`{pap_bit}\n")

        parts.append(f"# {factsheet.title}\n")

        for slot in profile.sections:
            if slot.render_mode == RenderMode.DETERMINISTIC:
                rendered = self._render_deterministic_slot(slot, factsheet, profile)
                if rendered:
                    parts.append(self._heading_line(slot) + "\n" + rendered + "\n")
                    audits.append(SlotAudit(slot.slot_id, "deterministic", 1, False, None))
                continue

            # LLM_PROSE or HYBRID slot
            slot_facts = self._slice_facts(factsheet, slot)
            if not slot_facts and slot.omit_if_no_facts and slot.slot_id not in custom_map:
                continue

            if slot.slot_id in custom_map:
                custom_txt = re.sub(
                    rf"^\s*#{{1,6}}\s+{re.escape(slot.heading)}\s*\n+",
                    "",
                    custom_map[slot.slot_id],
                    flags=re.I,
                ).strip()
                rep = self.linter.lint_slot(
                    slot.slot_id,
                    custom_txt,
                    factsheet,
                    profile,
                    require_citations=bool(slot_facts),
                    require_ttp_binding=slot.require_ttp_binding,
                )
                prose_text = custom_txt
                audit = SlotAudit(slot.slot_id, "host_agent_custom", 1, False, rep)
            else:
                prose_text, audit = self._generate_prose_slot(slot, slot_facts, factsheet, profile, llm_callback)
            audits.append(audit)

            section_body = prose_text
            if slot.render_mode == RenderMode.HYBRID:
                det_extra = self._render_deterministic_slot(slot, factsheet, profile)
                if det_extra:
                    section_body = prose_text + "\n\n" + det_extra

            parts.append(self._heading_line(slot) + "\n" + section_body + "\n")

        if profile.formatting.tlp_banner_position == "top_and_bottom":
            parts.append(f"---\n> **END OF REPORT — HANDLING:** `TLP:{factsheet.tlp}`")

        prose_audits = [a for a in audits if a.lint_report is not None]
        if prose_audits:
            overall_passed = all(a.lint_report.passed for a in prose_audits if a.lint_report)
            avg_score = round(sum(a.lint_report.score for a in prose_audits if a.lint_report) / len(prose_audits))
        else:
            overall_passed = True
            avg_score = 100

        return GeneratedReport(
            profile_id=profile.profile_id,
            markdown="\n".join(parts).strip() + "\n",
            overall_lint_passed=overall_passed,
            overall_quality_score=avg_score,
            slot_audits=audits,
        )

    def _heading_line(self, slot: SectionSlotSpec) -> str:
        return f"{'#' * slot.heading_level} {slot.heading}"

    _LOW_SIGNAL_FACT_RE = re.compile(
        r"(?:returned\s+0\b|matched\s+0\b|has\s+no\s+(?:passive|indexed)\s+record|0\s+pulse\(s\),\s*0\s+passive\s+DNS|"
        r"not\s+currently\s+listed|returned\s+HTTP\s+40[13]|malicious=0,\s+suspicious=0)",
        re.I,
    )

    def _slice_facts(self, factsheet: FactSheet, slot: SectionSlotSpec) -> list[FactItem]:
        if not slot.allowed_fact_types:
            candidates = list(factsheet.facts)
            limit = 10
        else:
            allowed_set = set(slot.allowed_fact_types)
            filtered = [f for f in factsheet.facts if f.fact_type in allowed_set]
            candidates = filtered if filtered else list(factsheet.facts)
            limit = 10 if filtered else 6

        high_priority_types = {
            FactType.ANALYTIC_JUDGMENT,
            FactType.ATTRIBUTION_EVIDENCE,
            FactType.CVE,
            FactType.TTP,
            FactType.VICTIMOLOGY,
        }

        def _rank(f: FactItem) -> int:
            if f.fact_type in high_priority_types:
                return 0
            if self._LOW_SIGNAL_FACT_RE.search(f.text):
                return 2
            return 1

        ranked = sorted(candidates, key=_rank)
        return ranked[:limit]

    def _defang_prose_text(self, text: str, factsheet: FactSheet, profile: StyleProfile) -> str:
        """Deterministically defang indicator values inside prose when the StyleProfile requires defanging."""
        if profile.formatting.defang_style not in ("brackets_hxxp", "dual"):
            return text
        out = text
        # Replace longest indicators first so `lc.bonus202.org` is defanged before `bonus202.org`
        defangable = sorted(
            (
                ind
                for ind in (*factsheet.indicators, *factsheet.hunting_leads)
                if ind.ioc_type in ("url", "domain", "ip", "ipv4")
                and ind.technical_value
                and ind.technical_value != ind.display_value
            ),
            key=lambda i: len(i.technical_value),
            reverse=True,
        )
        for ind in defangable:
            pat = re.compile(
                rf"(?<![A-Za-z0-9\-\[\.])({re.escape(ind.technical_value)})(?![A-Za-z0-9\-])",
                re.I,
            )
            out = pat.sub(ind.display_value, out)
        return out

    def _build_micro_prompt(
        self,
        slot: SectionSlotSpec,
        slot_facts: list[FactItem],
        factsheet: FactSheet,
        profile: StyleProfile,
        prior_violations: list[str] | None = None,
    ) -> str:
        facts_block = "\n".join(
            f"- [{f.id}] ({f.admiralty_grade}, {f.fact_type.value}): {self._defang_prose_text(f.text, factsheet, profile)}"
            for f in slot_facts
        )
        lines = [
            f"Write ONLY the section '{slot.heading}' for a {profile.name} ({profile.target_audience}).",
            f"STRICT CONSTRAINTS: max {slot.max_sentences or 4} sentences; active voice; plain factual prose.",
            "EVERY factual sentence MUST cite at least one valid [F#] from the list below.",
            "NEVER invent CVEs, ATT&CK IDs, hashes, IPs, or statistics not present in the facts.",
            "NEVER combine Likelihood (likely/unlikely/probable) and Confidence (high/moderate/low confidence) in the same sentence.",
            "FORBIDDEN SLOP: delve, tapestry, underscores, paramount, ever-evolving threat landscape, robust, sophisticated, bad actors, In conclusion.",
        ]
        if profile.formatting.defang_style in ("brackets_hxxp", "dual"):
            lines.append(
                "DEFANGING: Keep all domains, URLs, and IP addresses defanged with [.] (e.g., example[.]com). "
                "NEVER defang CVEs, ATT&CK T-IDs, or software versions."
            )
        if slot.output_format == "bullets":
            lines.append("FORMAT: Output concise markdown bullets starting with '* ', each ending with [F#].")
        if slot.require_confidence_tag:
            lines.append(
                "CONFIDENCE TAG: Prefix each bullet with [High Confidence], [Moderate Confidence], or [Low Confidence], "
                "and do NOT use likelihood words (likely, unlikely, probable) in that same bullet."
            )
        if factsheet.ach_summary and factsheet.ach_summary.get("confidence_cap") in ("Low", "Moderate"):
            cap = factsheet.ach_summary["confidence_cap"]
            ru_code = factsheet.ach_summary.get("runner_up_code") or "H2"
            ru_stmt = str(factsheet.ach_summary.get("runner_up_statement") or "competing hypothesis")[:180]
            lines.append(
                f"ACH CONFIDENCE CAP ({cap.upper()}): Competing hypothesis {ru_code} ({ru_stmt}) is NOT falsified "
                f"(margin={factsheet.ach_summary.get('margin', 0.0)}). NEVER claim '[High Confidence]' or 'exclusively operates' "
                f"for attribution judgments; cap attribution confidence at '[{cap} Confidence]' and explicitly mention the unresolved competing hypothesis."
            )
        if slot.exemplar_snippet:
            lines.append(f"STYLE EXEMPLAR (match this density & tone, do not copy facts):\n{slot.exemplar_snippet}")
        lines.append(f"VERIFIED FACTS:\n{facts_block}")
        if prior_violations:
            lines.append("FIX THESE EXACT LINTER VIOLATIONS FROM YOUR PREVIOUS DRAFT:\n- " + "\n- ".join(prior_violations))
        return "\n\n".join(lines)

    def _deterministic_extractive_fallback(
        self,
        slot: SectionSlotSpec,
        slot_facts: list[FactItem],
        factsheet: FactSheet,
        profile: StyleProfile,
    ) -> str:
        """Zero-slop, 100% grounded fallback if no LLM is attached or a weak LLM fails linting."""
        if not slot_facts:
            return "Insufficient verified telemetry was collected for this section (`INSUFFICIENT_EVIDENCE`)."
        limit = slot.max_sentences or 4
        chosen = slot_facts[:limit]
        if slot.output_format == "bullets":
            out = []
            ach_cap = (factsheet.ach_summary or {}).get("confidence_cap", "Moderate")
            for f in chosen:
                if slot.require_confidence_tag:
                    tag_lvl = ach_cap if f.source_name == "ach_engine" else "Moderate"
                    conf = f"[{tag_lvl} Confidence] "
                else:
                    conf = ""
                safe_text = self._defang_prose_text(f.text.rstrip("."), factsheet, profile)
                out.append(f"* {conf}{safe_text} [{f.id}].")
            return "\n".join(out)
        # Concise active prose assembled directly from verified facts (defanged safely)
        return " ".join(
            f"{self._defang_prose_text(f.text.rstrip('.'), factsheet, profile)} [{f.id}]." for f in chosen
        )

    def _generate_prose_slot(
        self,
        slot: SectionSlotSpec,
        slot_facts: list[FactItem],
        factsheet: FactSheet,
        profile: StyleProfile,
        llm_callback: LLMProseCallback | None,
    ) -> tuple[str, SlotAudit]:
        if llm_callback is None:
            txt = self._deterministic_extractive_fallback(slot, slot_facts, factsheet, profile)
            rep = self.linter.lint_slot(
                slot.slot_id,
                txt,
                factsheet,
                profile,
                require_citations=bool(slot_facts),
                require_ttp_binding=slot.require_ttp_binding,
            )
            return txt, SlotAudit(slot.slot_id, "deterministic_fallback", 1, True, rep)

        prior_fixes: list[str] | None = None
        last_report: LintReport | None = None
        for attempt in range(1, self.max_repairs + 2):
            prompt = self._build_micro_prompt(slot, slot_facts, factsheet, profile, prior_violations=prior_fixes)
            draft = llm_callback(prompt, slot, attempt).strip()
            # Strip accidental duplicate section heading if the LLM echoed `## Heading` / `### Heading`
            draft = re.sub(
                rf"^\s*#{{1,6}}\s+{re.escape(slot.heading)}\s*\n+",
                "",
                draft,
                flags=re.I,
            ).strip()
            report = self.linter.lint_slot(
                slot.slot_id,
                draft,
                factsheet,
                profile,
                require_citations=bool(slot_facts),
                require_ttp_binding=slot.require_ttp_binding,
            )
            last_report = report
            if report.passed:
                return draft, SlotAudit(slot.slot_id, "llm_micro_slot", attempt, False, report)
            prior_fixes = [f"[{v.rule_id}] {v.message} -> {v.repair_instruction}" for v in report.hard_fails or report.violations]

        # Bounded retries exhausted on weak LLM -> safe deterministic fallback (never ship slop!)
        fallback_txt = self._deterministic_extractive_fallback(slot, slot_facts, factsheet, profile)
        fb_report = self.linter.lint_slot(
            slot.slot_id,
            fallback_txt,
            factsheet,
            profile,
            require_citations=bool(slot_facts),
            require_ttp_binding=slot.require_ttp_binding,
        )
        return fallback_txt, SlotAudit(
            slot.slot_id,
            "llm_fallback_after_lint_fail",
            self.max_repairs + 1,
            True,
            fb_report if fb_report.passed else last_report,
        )

    _RAW_IPV4_RE = re.compile(r"(?<![A-Za-z0-9.\[\]\-])(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?![0-9.\]])")
    _RAW_URL_RE = re.compile(r"\b(https?://)([A-Za-z0-9.-]+\.[A-Za-z]{2,})(/[^\s)\"']*)?", re.I)

    def _defang_objective_text(self, text: str, factsheet: FactSheet, profile: StyleProfile) -> str:
        """Defang all known indicators plus any remaining bare IPv4/URLs (e.g. CDN decoys) in report metadata."""
        out = self._defang_prose_text(text, factsheet, profile)
        if profile.formatting.defang_style not in ("brackets_hxxp", "dual"):
            return out
        out = self._RAW_URL_RE.sub(
            lambda m: (
                ("hxxps://" if m.group(1).lower() == "https://" else "hxxp://")
                + m.group(2).replace(".", "[.]")
                + (m.group(3) or "")
            ),
            out,
        )

        def _ip_sub(m: re.Match[str]) -> str:
            parts = m.group(1).split(".")
            if all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
                return "[.]".join(parts)
            return m.group(1)

        return self._RAW_IPV4_RE.sub(_ip_sub, out)

    def _render_deterministic_slot(
        self,
        slot: SectionSlotSpec,
        factsheet: FactSheet,
        profile: StyleProfile,
    ) -> str:
        sid = slot.slot_id
        if sid == "header":
            safe_objective = self._defang_objective_text(factsheet.objective, factsheet, profile)
            return "\n".join([
                "| Field | Value |",
                "| :--- | :--- |",
                f"| **Report ID** | `{factsheet.report_id}` |",
                f"| **Style Profile** | `{profile.profile_id}` ({profile.name}) |",
                f"| **Generated (UTC)** | `{factsheet.generated_utc}` |",
                f"| **Handling** | `TLP:{factsheet.tlp}` · `PAP:{factsheet.pap}` |",
                f"| **Objective / PIR** | {safe_objective} |",
            ])

        if sid == "iocs":
            net_and_host = [
                i for i in factsheet.indicators if i.ioc_type not in ("attack_pattern", "cve")
            ]
            leads = list(factsheet.hunting_leads or [])
            if not net_and_host and not leads:
                return ""
            rows: list[str] = []
            if net_and_host:
                rows.extend([
                    "| Type | Indicator (Defanged) | Role | First Seen (UTC) | Citations |",
                    "| :--- | :--- | :--- | :--- | :--- |",
                ])
                for ind in net_and_host:
                    cites = " ".join(f"[{fid}]" for fid in ind.fact_ids) or "—"
                    rows.append(
                        f"| `{ind.ioc_type}` | `{ind.display_value}` | `{ind.role}` | `{ind.first_seen_utc or '—'}` | {cites} |"
                    )
                if profile.formatting.include_raw_ioc_codeblock:
                    raw_block = "\n".join(ind.technical_value for ind in net_and_host)
                    rows.extend(["", "**Clean Ingestion Block (SOC / SIEM — Confirmed IOCs Only):**", "```text", raw_block, "```"])
            if leads:
                rows.extend([
                    "",
                    "### Unverified Hunting Leads (Do Not Block Without Corroboration)",
                    "| Type | Lead (Defanged) | Origin / Basis | Citations |",
                    "| :--- | :--- | :--- | :--- |",
                ])
                for ld in leads:
                    cites = " ".join(f"[{fid}]" for fid in ld.fact_ids) or "—"
                    rows.append(f"| `{ld.ioc_type}` | `{ld.display_value}` | `{ld.role}` | {cites} |")
            return "\n".join(rows)

        if sid == "mitre_table":
            ttps = [i for i in factsheet.indicators if i.ioc_type == "attack_pattern"]
            if not ttps:
                return ""
            rows = ["| Technique ID | Observed Context | Citations |", "| :--- | :--- | :--- |"]
            for t in ttps:
                cites = " ".join(f"[{fid}]" for fid in t.fact_ids) or "—"
                rows.append(f"| `{t.technical_value}` | Observed in investigation telemetry | {cites} |")
            return "\n".join(rows)

        if sid == "timeline":
            if not factsheet.facts:
                return ""
            rows = ["| Timestamp (UTC) | Source | Admiralty | Observed Fact | ID |", "| :--- | :--- | :--- | :--- | :--- |"]
            for f in factsheet.facts:
                rows.append(
                    f"| `{f.timestamp_utc or '—'}` | `{f.source_name}` | `{f.admiralty_grade}` | {f.text} | `[{f.id}]` |"
                )
            return "\n".join(rows)

        if sid in ("mitigations", "priority_actions"):
            if not factsheet.mitigations:
                return ""
            rows = ["| Priority | Anchored CVE / TTP | Action | Validation Check |", "| :--- | :--- | :--- | :--- |"]
            for m in factsheet.mitigations:
                rows.append(f"| **{m['priority']}** | `{m['anchor']}` | {m['action']} | {m['validation']} |")
            return "\n".join(rows)

        if sid == "detections":
            if not factsheet.detections:
                return ""
            blocks = []
            for fname, code in factsheet.detections.items():
                lang = "yaml" if fname.endswith(".yml") else "yara"
                blocks.append(f"### `{fname}`\n```{lang}\n{code.strip()}\n```")
            return "\n\n".join(blocks)

        if sid == "attribution_ach":
            if not factsheet.ach_summary and not factsheet.silent_overlaps:
                return ""
            out: list[str] = []
            if factsheet.ach_summary:
                out.extend([
                    "| Code | Hypothesis | Devil's Advocate | Inconsistency Penalty |",
                    "| :--- | :--- | :--- | ---: |",
                ])
                for code, stmt, da, pen in factsheet.ach_summary["ranked"]:
                    out.append(f"| **{code}** | {stmt} | {'Yes' if da else 'No'} | `{pen}` |")
                for lp in factsheet.ach_summary.get("linchpins", []):
                    out.append(f"\n* **Linchpin Sensitivity:** {lp}")
            if factsheet.silent_overlaps:
                out.append("\n**Cross-Campaign Silent Overlaps:**")
                for ov in factsheet.silent_overlaps:
                    out.append(f"* `{ov['entity']}` (quality `{ov['score']}`) ↔ {', '.join(ov['cases'])}")
            return "\n".join(out)

        if sid == "gaps_and_sources":
            out = []
            if factsheet.intelligence_gaps:
                out.append("**Declared Intelligence Gaps:**")
                for g in factsheet.intelligence_gaps:
                    out.append(f"* {g}")
                out.append("")
            out.append("**Verified Fact Ledger & SHA-256 Receipts:**")
            out.append("| Fact | Source | Admiralty | Receipt SHA-256 |")
            out.append("| :--- | :--- | :--- | :--- |")
            for f in factsheet.facts:
                out.append(f"| `[{f.id}]` | `{f.source_name}` | `{f.admiralty_grade}` | `{f.receipt_sha256[:16] or 'derived'}` |")
            return "\n".join(out)

        # For HYBRID technical_analysis, attach concise CVE / infrastructure summary if present
        if sid == "technical_analysis":
            cves = [i for i in factsheet.indicators if i.ioc_type == "cve"]
            if cves:
                rows = ["| CVE | Role | Citations |", "| :--- | :--- | :--- |"]
                for c in cves:
                    rows.append(f"| `{c.technical_value}` | `{c.role}` | {' '.join(f'[{fid}]' for fid in c.fact_ids) or '—'} |")
                return "\n".join(rows)
        return ""
