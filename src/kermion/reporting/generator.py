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

from ..ach import ACHEvaluation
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

    entities = store.get_investigation_entities(inv.id)
    receipts = store.get_investigation_receipts(inv.id)
    fact_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.FACT)
    hygiene_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.HYGIENE_BLOCK)
    receipt_by_id = {r.id: r for r in receipts}

    facts: list[FactItem] = []
    f_idx = 1

    all_ttps = [e.canonical_value for e in entities if e.entity_type == EntityType.ATTACK_PATTERN]
    all_cves = [e.canonical_value for e in entities if e.entity_type == EntityType.CVE]
    all_clean_ent_vals = [e.canonical_value for e in entities if e.hygiene_status != HygieneAction.BLOCK]

    for fn in fact_nodes:
        rec = receipt_by_id.get(fn.evidence_receipt_id or "")
        for text_fact in fn.content.get("facts", []):
            facts.append(
                FactItem(
                    id=f"F{f_idx}",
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
            f_idx += 1

    # Add ACH verdict as explicit Analytic Judgment fact
    ach_dict: dict[str, Any] | None = None
    if ach and ach.leading_hypothesis:
        ach_dict = {
            "ranked": [(h.code, h.statement, h.is_devils_advocate, sc) for h, sc in ach.ranked_hypotheses],
            "leading_code": ach.leading_hypothesis.code,
            "leading_statement": ach.leading_hypothesis.statement,
            "margin": ach.margin_to_runner_up,
            "linchpins": [lp.explanation for lp in ach.linchpins],
            "noise": ach.low_diagnosticity_noise,
        }
        facts.append(
            FactItem(
                id=f"F{f_idx}",
                fact_type=FactType.ANALYTIC_JUDGMENT,
                text=(
                    f"Competing hypotheses evaluation selected {ach.leading_hypothesis.code} "
                    f"({ach.leading_hypothesis.statement}) with margin {ach.margin_to_runner_up}."
                ),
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

    # Build 3-state IndicatorRecords strictly for HygieneAction.ALLOW observables
    # (excludes both BLOCK sinkholes/private IPs and REROUTE shared CDN/Cloudflare proxies!)
    indicators: list[IndicatorRecord] = []
    for e in entities:
        if e.hygiene_status != HygieneAction.ALLOW:
            continue
        if e.entity_type in (
            EntityType.IP,
            EntityType.DOMAIN,
            EntityType.URL,
            EntityType.SHA256,
            EntityType.TELEGRAM_BOT,
            EntityType.DISCORD_WEBHOOK,
            EntityType.CVE,
            EntityType.ATTACK_PATTERN,
        ):
            indicators.append(
                IndicatorRecord.from_raw(
                    ioc_type=e.entity_type.value,
                    value=e.canonical_value,
                    role="origin_or_c2" if e.attributes.get("origin_leak_hint") else "observed",
                    first_seen_utc=e.first_observed_at,
                    last_seen_utc=e.last_observed_at,
                    linked_ttps=all_ttps[:5],
                    fact_ids=[facts[0].id] if facts else [],
                )
            )

    # Generate TTP/artifact-bound concrete mitigations (never generic boilerplate!)
    mitigations: list[dict[str, str]] = []
    for cve in all_cves:
        mitigations.append(
            {
                "priority": "Immediate (0-72h)",
                "anchor": cve,
                "action": f"Patch affected exposed services for {cve} and verify version remediation.",
                "validation": f"Verify exposed port/banner scan no longer advertises vulnerable {cve} build.",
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
    if any(e.entity_type == EntityType.DOMAIN and e.hygiene_status == HygieneAction.ALLOW for e in entities):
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
    if hygiene_nodes:
        gaps.append(
            f"{len(hygiene_nodes)} CDN/noise/sinkhole node(s) intentionally excluded by Pivot Hygiene to prevent false clustering."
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
    ) -> GeneratedReport:
        parts: list[str] = []
        audits: list[SlotAudit] = []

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
            if not slot_facts and slot.omit_if_no_facts:
                continue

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
                for ind in factsheet.indicators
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
            for f in chosen:
                conf = "[Moderate Confidence] " if slot.require_confidence_tag else ""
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

    def _render_deterministic_slot(
        self,
        slot: SectionSlotSpec,
        factsheet: FactSheet,
        profile: StyleProfile,
    ) -> str:
        sid = slot.slot_id
        if sid == "header":
            return "\n".join([
                f"| Field | Value |",
                f"| :--- | :--- |",
                f"| **Report ID** | `{factsheet.report_id}` |",
                f"| **Style Profile** | `{profile.profile_id}` ({profile.name}) |",
                f"| **Generated (UTC)** | `{factsheet.generated_utc}` |",
                f"| **Handling** | `TLP:{factsheet.tlp}` · `PAP:{factsheet.pap}` |",
                f"| **Objective / PIR** | {factsheet.objective} |",
            ])

        if sid == "iocs":
            net_and_host = [
                i for i in factsheet.indicators if i.ioc_type not in ("attack_pattern", "cve")
            ]
            if not net_and_host:
                return ""
            rows = [
                "| Type | Indicator (Defanged) | Role | First Seen (UTC) | Citations |",
                "| :--- | :--- | :--- | :--- | :--- |",
            ]
            for ind in net_and_host:
                cites = " ".join(f"[{fid}]" for fid in ind.fact_ids) or "—"
                rows.append(
                    f"| `{ind.ioc_type}` | `{ind.display_value}` | `{ind.role}` | `{ind.first_seen_utc or '—'}` | {cites} |"
                )
            if profile.formatting.include_raw_ioc_codeblock:
                raw_block = "\n".join(ind.technical_value for ind in net_and_host)
                rows.extend(["", "**Clean Ingestion Block (SOC / SIEM):**", "```text", raw_block, "```"])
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
