"""Core Reporting Data Models, Safe Defanger, and 6 Built-In Elite CTI Style Profiles."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
import json
from pathlib import Path
import re
from typing import Any

from ..config_io import load_config_file


class RenderMode(str, Enum):
    DETERMINISTIC = "deterministic"  # Pure Python render (LLM never touches IOCs/tables/hashes)
    LLM_PROSE = "llm_prose"          # Micro-slot constrained prose generation
    HYBRID = "hybrid"                # Deterministic table + short constrained LLM synthesis


class FactType(str, Enum):
    OBSERVED_FACT = "observed_fact"
    ANALYTIC_JUDGMENT = "analytic_judgment"
    INTELLIGENCE_GAP = "intelligence_gap"
    INDICATOR = "indicator"
    TTP = "ttp"
    CVE = "cve"
    TIMELINE_EVENT = "timeline_event"
    DETECTION_RULE = "detection_rule"
    MITIGATION_CONTROL = "mitigation_control"
    VICTIMOLOGY = "victimology"
    ATTRIBUTION_EVIDENCE = "attribution_evidence"


def defang_indicator(ioc_type: str, value: str) -> str:
    """Deterministically defang malicious IOCs while respecting the DO-NOT-DEFANG allowlist."""
    val = value.strip()
    t = ioc_type.lower()
    # Strict DO-NOT-DEFANG types (hashes, CVEs, ATT&CK IDs, filepaths, mutexes)
    if t in ("sha256", "sha1", "md5", "cve", "attack_pattern", "filepath", "registry", "mutex"):
        return val
    if t == "url":
        out = re.sub(r"^https://", "hxxps://", val, flags=re.I)
        out = re.sub(r"^http://", "hxxp://", out, flags=re.I)
        out = re.sub(r"^ftp://", "fxxp://", out, flags=re.I)
        # Defang dots only in the authority/host portion
        parts = out.split("://", 1)
        if len(parts) == 2:
            host_and_path = parts[1].split("/", 1)
            host_defanged = host_and_path[0].replace(".", "[.]")
            return f"{parts[0]}://{host_defanged}" + (f"/{host_and_path[1]}" if len(host_and_path) == 2 else "")
        return out.replace(".", "[.]")
    if t in ("domain", "ipv4", "ip"):
        return val.replace(".", "[.]")
    if t == "email":
        return val.replace("@", "[@]").replace(".", "[.]")
    return val


@dataclass
class FactItem:
    id: str                         # e.g. "F1", "F2"
    fact_type: FactType
    text: str
    source_name: str
    admiralty_grade: str = "B2"
    receipt_sha256: str = ""
    timestamp_utc: str | None = None
    tactic: str | None = None
    technique_ids: list[str] = field(default_factory=list)
    cve_ids: list[str] = field(default_factory=list)
    entities: list[str] = field(default_factory=list)


@dataclass
class IndicatorRecord:
    ioc_type: str
    technical_value: str
    display_value: str
    role: str = "observed"
    first_seen_utc: str | None = None
    last_seen_utc: str | None = None
    linked_ttps: list[str] = field(default_factory=list)
    fact_ids: list[str] = field(default_factory=list)

    @classmethod
    def from_raw(
        cls,
        ioc_type: str,
        value: str,
        role: str = "observed",
        first_seen_utc: str | None = None,
        last_seen_utc: str | None = None,
        linked_ttps: list[str] | None = None,
        fact_ids: list[str] | None = None,
    ) -> "IndicatorRecord":
        return cls(
            ioc_type=ioc_type,
            technical_value=value,
            display_value=defang_indicator(ioc_type, value),
            role=role,
            first_seen_utc=first_seen_utc,
            last_seen_utc=last_seen_utc,
            linked_ttps=linked_ttps or [],
            fact_ids=fact_ids or [],
        )


@dataclass
class FactSheet:
    report_id: str
    title: str
    objective: str
    tlp: str = "CLEAR"
    pap: str = "PASSIVE_ONLY"
    generated_utc: str = ""
    facts: list[FactItem] = field(default_factory=list)
    indicators: list[IndicatorRecord] = field(default_factory=list)
    hunting_leads: list[IndicatorRecord] = field(default_factory=list)
    intelligence_gaps: list[str] = field(default_factory=list)
    mitigations: list[dict[str, str]] = field(default_factory=list)
    detections: dict[str, str] = field(default_factory=dict)
    ach_summary: dict[str, Any] | None = None
    silent_overlaps: list[dict[str, Any]] = field(default_factory=list)

    def fact_ids(self) -> set[str]:
        return {f.id for f in self.facts}

    def allowed_entities(self) -> set[str]:
        """All verified CVEs, MITRE T-IDs, IPs, domains, hashes allowed to appear in prose."""
        allowed: set[str] = set()
        for f in self.facts:
            for tid in f.technique_ids:
                allowed.add(tid.upper())
            for cve in f.cve_ids:
                allowed.add(cve.upper())
            for ent in f.entities:
                allowed.add(ent.lower())
                allowed.add(ent.replace(".", "[.]").lower())
        for ind in self.indicators:
            allowed.add(ind.technical_value.lower())
            allowed.add(ind.display_value.lower())
        for ld in self.hunting_leads:
            allowed.add(ld.technical_value.lower())
            allowed.add(ld.display_value.lower())
        return allowed


@dataclass
class SectionSlotSpec:
    slot_id: str
    heading: str
    render_mode: RenderMode
    heading_level: int = 2
    required: bool = True
    omit_if_no_facts: bool = True
    allowed_fact_types: list[FactType] = field(default_factory=list)
    max_sentences: int | None = None
    max_words: int | None = None
    output_format: str = "paragraph"  # paragraph | bullets | table | code_block
    imperative_voice: bool = False
    require_confidence_tag: bool = False
    require_ttp_binding: bool = False
    exemplar_snippet: str | None = None


@dataclass
class FormattingSpec:
    tlp_banner_position: str = "top_and_bottom"  # top | top_and_bottom | none
    include_pap: bool = True
    defang_style: str = "brackets_hxxp"          # brackets_hxxp | code_block_clean | dual
    citation_style: str = "inline_bracket_id"    # inline_bracket_id | footnote | none
    timestamp_format: str = "iso8601_utc"
    confidence_framework: str = "icd203_3tier"   # icd203_3tier | admiralty | stix_numeric
    include_raw_ioc_codeblock: bool = False


@dataclass
class StylometricTargets:
    target_sentence_words_min: int = 10
    target_sentence_words_max: int = 24
    max_sentences_per_paragraph: int = 4
    max_passive_voice_ratio: float = 0.25
    max_em_dashes_per_250_words: float = 1.5
    pov: str = "third_person_institutional"
    tone_descriptors: list[str] = field(default_factory=lambda: ["clinical", "precise", "evidence-first"])


@dataclass
class StyleProfile:
    profile_id: str
    name: str
    archetype_base: str
    mitre_goal: str  # Inform | Change | Find | Know
    target_audience: str
    job_to_be_done: str
    sections: list[SectionSlotSpec]
    formatting: FormattingSpec = field(default_factory=FormattingSpec)
    stylometrics: StylometricTargets = field(default_factory=StylometricTargets)
    extra_banned_phrases: list[str] = field(default_factory=list)
    preferred_terminology: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        for sec in raw["sections"]:
            sec["render_mode"] = sec["render_mode"].value if isinstance(sec["render_mode"], Enum) else sec["render_mode"]
            sec["allowed_fact_types"] = [
                ft.value if isinstance(ft, Enum) else ft for ft in sec["allowed_fact_types"]
            ]
        return raw

    def save_json(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return p

    @classmethod
    def load_file(cls, path: str | Path) -> "StyleProfile":
        raw = load_config_file(path)
        sections = [
            SectionSlotSpec(
                slot_id=s["slot_id"],
                heading=s["heading"],
                render_mode=RenderMode(s["render_mode"]),
                heading_level=int(s.get("heading_level", 2)),
                required=bool(s.get("required", True)),
                omit_if_no_facts=bool(s.get("omit_if_no_facts", True)),
                allowed_fact_types=[FactType(ft) for ft in s.get("allowed_fact_types", [])],
                max_sentences=s.get("max_sentences"),
                max_words=s.get("max_words"),
                output_format=s.get("output_format", "paragraph"),
                imperative_voice=bool(s.get("imperative_voice", False)),
                require_confidence_tag=bool(s.get("require_confidence_tag", False)),
                require_ttp_binding=bool(s.get("require_ttp_binding", False)),
                exemplar_snippet=s.get("exemplar_snippet"),
            )
            for s in raw.get("sections", [])
        ]
        return cls(
            profile_id=raw["profile_id"],
            name=raw["name"],
            archetype_base=raw.get("archetype_base", "custom"),
            mitre_goal=raw.get("mitre_goal", "Change"),
            target_audience=raw.get("target_audience", "CTI Analysts"),
            job_to_be_done=raw.get("job_to_be_done", "Deliver verified intelligence."),
            sections=sections,
            formatting=FormattingSpec(**(raw.get("formatting") or {})),
            stylometrics=StylometricTargets(**(raw.get("stylometrics") or {})),
            extra_banned_phrases=list(raw.get("extra_banned_phrases") or []),
            preferred_terminology=dict(raw.get("preferred_terminology") or {}),
        )


# =============================================================================
# 6 BUILT-IN ELITE CTI ARCHETYPES (Distilled from 12 Real-World Publishers)
# =============================================================================
def _build_builtin_profiles() -> dict[str, StyleProfile]:
    all_prose_facts = [
        FactType.OBSERVED_FACT,
        FactType.ANALYTIC_JUDGMENT,
        FactType.VICTIMOLOGY,
        FactType.ATTRIBUTION_EVIDENCE,
        FactType.CVE,
        FactType.TTP,
    ]

    executive_brief = StyleProfile(
        profile_id="executive_brief",
        name="Executive Strategic Brief (BLUF / CISO)",
        archetype_base="executive_brief",
        mitre_goal="Inform",
        target_audience="CISO, Board, VP Engineering & Risk",
        job_to_be_done="Enable a 2-minute risk prioritization or escalation decision with zero raw IOC noise.",
        sections=[
            SectionSlotSpec("header", "Metadata & Handling", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
            SectionSlotSpec(
                "bluf",
                "Bottom Line Up Front (BLUF)",
                RenderMode.LLM_PROSE,
                allowed_fact_types=all_prose_facts,
                max_sentences=3,
                max_words=75,
                omit_if_no_facts=False,
                exemplar_snippet=(
                    "A financially motivated cluster targeted European retail banking credentials using "
                    "reverse-proxy phishing infrastructure [F1]. Telemetry confirmed exposure of two staging "
                    "domains impersonating regional login portals [F2]. Security teams should deploy the linked "
                    "DNS and session-revocation controls within 24 hours [F3]."
                ),
            ),
            SectionSlotSpec(
                "key_judgments",
                "Key Judgments",
                RenderMode.LLM_PROSE,
                allowed_fact_types=[FactType.ANALYTIC_JUDGMENT, FactType.OBSERVED_FACT, FactType.ATTRIBUTION_EVIDENCE],
                max_sentences=5,
                output_format="bullets",
                require_confidence_tag=True,
            ),
            SectionSlotSpec(
                "priority_actions",
                "Priority Actions & Ownership",
                RenderMode.DETERMINISTIC,
                allowed_fact_types=[FactType.MITIGATION_CONTROL, FactType.CVE, FactType.TTP],
                output_format="table",
                imperative_voice=True,
                require_ttp_binding=True,
            ),
            SectionSlotSpec(
                "gaps_and_sources",
                "Intelligence Gaps & Evidence Provenance",
                RenderMode.DETERMINISTIC,
                omit_if_no_facts=False,
            ),
        ],
        formatting=FormattingSpec(include_raw_ioc_codeblock=False),
        stylometrics=StylometricTargets(target_sentence_words_max=22, max_sentences_per_paragraph=3),
    )

    campaign_attribution = StyleProfile(
        profile_id="campaign_attribution",
        name="Campaign & Attribution Intelligence (Mandiant / Insikt / Unit 42)",
        archetype_base="campaign_attribution",
        mitre_goal="Change",
        target_audience="CTI Analysts, Threat Intel Leads, Senior SecOps",
        job_to_be_done="Explain what changed, assess attribution with competing hypotheses, and link controls to TTPs.",
        sections=[
            SectionSlotSpec("header", "Metadata & Handling", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
            SectionSlotSpec(
                "bluf",
                "Executive Summary (BLUF)",
                RenderMode.LLM_PROSE,
                allowed_fact_types=all_prose_facts,
                max_sentences=4,
                max_words=95,
                omit_if_no_facts=False,
                exemplar_snippet=(
                    "Analysts identified an active credential-harvesting and infostealer cluster operating behind "
                    "CDN-masked domains [F1]. Passive SPF correlation exposed a dedicated origin server linked "
                    "to a prior Q3 stealer campaign [F2]. Analysts assess this infrastructure belongs to the "
                    "same financially motivated operator [F3]."
                ),
            ),
            SectionSlotSpec(
                "key_judgments",
                "Key Judgments",
                RenderMode.LLM_PROSE,
                allowed_fact_types=[FactType.ANALYTIC_JUDGMENT, FactType.ATTRIBUTION_EVIDENCE, FactType.OBSERVED_FACT],
                max_sentences=5,
                output_format="bullets",
                require_confidence_tag=True,
            ),
            SectionSlotSpec(
                "technical_analysis",
                "Technical & Infrastructure Analysis",
                RenderMode.HYBRID,
                allowed_fact_types=[FactType.OBSERVED_FACT, FactType.INDICATOR, FactType.TTP, FactType.CVE],
                max_sentences=6,
            ),
            SectionSlotSpec(
                "attribution_ach",
                "Attribution & Competing Hypotheses (ACH)",
                RenderMode.DETERMINISTIC,
                allowed_fact_types=[FactType.ATTRIBUTION_EVIDENCE, FactType.ANALYTIC_JUDGMENT],
            ),
            SectionSlotSpec(
                "mitigations",
                "Prioritized Mitigations",
                RenderMode.DETERMINISTIC,
                allowed_fact_types=[FactType.MITIGATION_CONTROL, FactType.TTP, FactType.CVE],
                output_format="table",
                imperative_voice=True,
                require_ttp_binding=True,
            ),
            SectionSlotSpec("iocs", "Indicators of Compromise (Defanged)", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("gaps_and_sources", "Intelligence Gaps & Evidence Receipts", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
        ],
    )

    dfir_intrusion = StyleProfile(
        profile_id="dfir_intrusion",
        name="Tactical Intrusion & DFIR Walkthrough (The DFIR Report Style)",
        archetype_base="dfir_intrusion",
        mitre_goal="Find",
        target_audience="SOC Analysts, Incident Responders, Detection Engineers",
        job_to_be_done="Replay exact observable tradecraft and deliver ready-to-deploy detections and hunts.",
        sections=[
            SectionSlotSpec("header", "Incident Metadata & Handling", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
            SectionSlotSpec(
                "bluf",
                "Case Summary",
                RenderMode.LLM_PROSE,
                allowed_fact_types=all_prose_facts,
                max_sentences=4,
                max_words=85,
                omit_if_no_facts=False,
                exemplar_snippet=(
                    "Initial access occurred via spearphishing link hosting a staged PowerShell payload [F1]. "
                    "The loader exfiltrated browser credentials through a hardcoded Telegram Bot API channel [F2]. "
                    "All observed host and network artifacts map to four ATT&CK techniques below [F3]."
                ),
            ),
            SectionSlotSpec("timeline", "Observed Artifact & Event Sequence", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("mitre_table", "MITRE ATT&CK Mapping (v18)", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("detections", "Detection Rules (Sigma / YARA-X)", RenderMode.DETERMINISTIC, output_format="code_block"),
            SectionSlotSpec("iocs", "Indicators of Compromise", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("gaps_and_sources", "Evidence Provenance & Gaps", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
        ],
        formatting=FormattingSpec(include_raw_ioc_codeblock=True, defang_style="dual"),
        stylometrics=StylometricTargets(target_sentence_words_max=19, max_passive_voice_ratio=0.20),
    )

    operational_advisory = StyleProfile(
        profile_id="operational_advisory",
        name="Operational Cybersecurity Advisory (CISA / FBI / Talos Style)",
        archetype_base="operational_advisory",
        mitre_goal="Change",
        target_audience="Enterprise Defenders, Vulnerability Managers, SecOps Admins",
        job_to_be_done="Enable immediate exposure checks, control validation, and prioritized patching/hardening.",
        sections=[
            SectionSlotSpec("header", "Advisory Header", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
            SectionSlotSpec("bluf", "Executive Summary (Action-First)", RenderMode.LLM_PROSE, allowed_fact_types=all_prose_facts, max_sentences=3, omit_if_no_facts=False),
            SectionSlotSpec("technical_analysis", "Technical Details & Threat Actor TTPs", RenderMode.HYBRID, allowed_fact_types=all_prose_facts, max_sentences=5),
            SectionSlotSpec("mitre_table", "MITRE ATT&CK Techniques", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("mitigations", "Prioritized Mitigations & Control Validation", RenderMode.DETERMINISTIC, output_format="table", imperative_voice=True, require_ttp_binding=True),
            SectionSlotSpec("iocs", "Indicators of Compromise (with Staleness Caveat)", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("gaps_and_sources", "References & Evidence Receipts", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
        ],
        formatting=FormattingSpec(include_raw_ioc_codeblock=True, defang_style="dual"),
    )

    actor_profile = StyleProfile(
        profile_id="actor_profile",
        name="Threat Actor Living Dossier (MITRE Know / CrowdStrike Style)",
        archetype_base="actor_profile",
        mitre_goal="Know",
        target_audience="CTI Analysts, Purple Teams, Strategic Risk Planners",
        job_to_be_done="Serve as an updatable reference dossier for threat modeling, clustering, and emulation.",
        sections=[
            SectionSlotSpec("header", "Actor / Cluster Identity Card", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
            SectionSlotSpec("bluf", "Executive Profile", RenderMode.LLM_PROSE, allowed_fact_types=all_prose_facts, max_sentences=4, omit_if_no_facts=False),
            SectionSlotSpec("technical_analysis", "Capabilities, Tooling & Infrastructure Patterns", RenderMode.HYBRID, allowed_fact_types=all_prose_facts, max_sentences=6),
            SectionSlotSpec("mitre_table", "Baseline MITRE ATT&CK Profile", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("attribution_ach", "Cluster Overlaps & ACH Evaluation", RenderMode.DETERMINISTIC),
            SectionSlotSpec("gaps_and_sources", "Intelligence Gaps & Evidence Receipts", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
        ],
    )

    malware_technical_dive = StyleProfile(
        profile_id="malware_technical_dive",
        name="Malware / Exploit Technical Deep-Dive (Securelist / Talos Style)",
        archetype_base="malware_technical_dive",
        mitre_goal="Find",
        target_audience="Malware Analysts, Reverse Engineers, Detection Engineers",
        job_to_be_done="Document binary/config internals, C2 protocol, and reproducible YARA-X/Suricata anchors.",
        sections=[
            SectionSlotSpec("header", "Sample / Artifact Identity Card", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
            SectionSlotSpec("bluf", "Technical Abstract", RenderMode.LLM_PROSE, allowed_fact_types=all_prose_facts, max_sentences=4, omit_if_no_facts=False),
            SectionSlotSpec("technical_analysis", "Technical Analysis & Extracted Configuration", RenderMode.HYBRID, allowed_fact_types=all_prose_facts, max_sentences=6),
            SectionSlotSpec("detections", "Detection Signatures (YARA-X / Sigma)", RenderMode.DETERMINISTIC, output_format="code_block"),
            SectionSlotSpec("iocs", "Sample & Network Indicators", RenderMode.DETERMINISTIC, output_format="table"),
            SectionSlotSpec("gaps_and_sources", "Provenance & Evidence Receipts", RenderMode.DETERMINISTIC, omit_if_no_facts=False),
        ],
        formatting=FormattingSpec(include_raw_ioc_codeblock=True),
        stylometrics=StylometricTargets(target_sentence_words_max=20),
    )

    return {
        p.profile_id: p
        for p in (
            executive_brief,
            campaign_attribution,
            dfir_intrusion,
            operational_advisory,
            actor_profile,
            malware_technical_dive,
        )
    }


BUILTIN_STYLE_PROFILES: dict[str, StyleProfile] = _build_builtin_profiles()


def get_builtin_profile(profile_id: str) -> StyleProfile:
    if profile_id not in BUILTIN_STYLE_PROFILES:
        valid = ", ".join(sorted(BUILTIN_STYLE_PROFILES))
        raise KeyError(f"Unknown built-in StyleProfile '{profile_id}'. Available: {valid}")
    return BUILTIN_STYLE_PROFILES[profile_id]
