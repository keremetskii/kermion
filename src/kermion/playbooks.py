"""Automated Investigation Playbook Runner (Nuclei-Style Declarative CTI Recipes).

Allows analysts & teams to run repeatable, fully automated end-to-end CTI investigations
combining:
  Seed / Local Report -> TLP & PAP Policy -> Built-In Connectors + Internal/External MCPs
  -> Pivot Hygiene & Active-SLAM Loop -> Pluggable Analytical Frameworks (Built-In or Custom)
  -> Zero-Slop Report Generation (Built-In Archetype or Custom User StyleProfile)
  -> STIX 2.1 + ATT&CK Navigator + Sigma / YARA-X Exports!
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config_io import load_config_file
from .engine import KermionEngine, InvestigationSummary
from .exporters import export_attack_navigator_layer, export_detection_scaffolds, export_stix21_bundle
from .frameworks import FrameworkAnalyzer, FrameworkEvaluationResult
from .models import EntityType, PAPMode, TLPLevel
from .reporting.generator import GeneratedReport, LLMProseCallback, MicroSlotReportGenerator, compile_factsheet_from_store
from .reporting.profiles import StyleProfile, get_builtin_profile


@dataclass
class PlaybookSpec:
    playbook_id: str
    name: str
    description: str
    objective: str
    default_tlp: TLPLevel = TLPLevel.CLEAR
    default_pap: PAPMode = PAPMode.PASSIVE_ONLY
    max_hops: int = 2
    max_intents: int = 25
    allowed_connectors: list[str] = field(default_factory=list)  # empty = all registered
    frameworks: list[str] = field(default_factory=lambda: ["diamond_model", "pyramid_of_pain"])
    report_profile: str = "campaign_attribution"
    export_stix: bool = True
    export_navigator: bool = True
    export_detections: bool = True
    analyst_hints: list[str] = field(default_factory=list)

    @classmethod
    def load_file(cls, path: str | Path) -> "PlaybookSpec":
        raw = load_config_file(path)
        return cls(
            playbook_id=raw["playbook_id"],
            name=raw["name"],
            description=raw.get("description", ""),
            objective=raw["objective"],
            default_tlp=TLPLevel(raw.get("default_tlp", "CLEAR")),
            default_pap=PAPMode(raw.get("default_pap", "PASSIVE_ONLY")),
            max_hops=int(raw.get("max_hops", 2)),
            max_intents=int(raw.get("max_intents", 25)),
            allowed_connectors=list(raw.get("allowed_connectors") or []),
            frameworks=list(raw.get("frameworks") or ["diamond_model"]),
            report_profile=str(raw.get("report_profile", "campaign_attribution")),
            export_stix=bool(raw.get("export_stix", True)),
            export_navigator=bool(raw.get("export_navigator", True)),
            export_detections=bool(raw.get("export_detections", True)),
            analyst_hints=list(raw.get("analyst_hints") or []),
        )


@dataclass
class PlaybookRunResult:
    playbook_id: str
    summary: InvestigationSummary
    framework_results: list[FrameworkEvaluationResult]
    report: GeneratedReport
    stix_bundle_json: str | None = None
    navigator_json: str | None = None
    detection_scaffolds: dict[str, str] = field(default_factory=dict)


BUILTIN_PLAYBOOKS: dict[str, PlaybookSpec] = {
    "phishing_stealer_pivot": PlaybookSpec(
        playbook_id="phishing_stealer_pivot",
        name="Phishing & Infostealer Infrastructure Pivot",
        description="Unwrap CDN-masked phishing domains, pivot to origin C2 / Telegram exfil channels, check Silent Overlaps, and emit detections.",
        objective="Map phishing/stealer infrastructure, unwrap CDN origin leaks, correlate past overlaps, and compile detections.",
        default_tlp=TLPLevel.GREEN,
        max_hops=2,
        max_intents=25,
        frameworks=["diamond_model", "pyramid_of_pain", "cyber_kill_chain"],
        report_profile="campaign_attribution",
        analyst_hints=[
            "Block raw reverse-IP pivots on CDN edges; prioritize origin IP leaks from SPF/CT SANs.",
            "Correlate extracted Telegram bot tokens and Discord webhooks across past cases.",
        ],
    ),
    "incoming_report_triage": PlaybookSpec(
        playbook_id="incoming_report_triage",
        name="Incoming Threat Report / Dark-Web Post Triage",
        description="Safely ingest untrusted report text under CaMeL quarantine, verify live observables passively, and produce a DFIR/SOC briefing.",
        objective="Extract and verify IOCs/TTPs from untrusted external report without falling for prompt injection or sinkhole traps.",
        default_tlp=TLPLevel.AMBER,
        max_hops=1,
        max_intents=15,
        frameworks=["mitre_attack_v18", "pyramid_of_pain"],
        report_profile="dfir_intrusion",
    ),
    "cve_emergency_sieve": PlaybookSpec(
        playbook_id="cve_emergency_sieve",
        name="Emergency CVE Exploitation & Exposure Sieve",
        description="Enrich CVE with EPSS/KEV signals, map affected exposed services, and compile an action-first Operational Advisory.",
        objective="Assess exploitation risk of target CVE and produce an action-first operational advisory with concrete validation steps.",
        default_tlp=TLPLevel.CLEAR,
        max_hops=1,
        max_intents=10,
        frameworks=["mitre_attack_v18"],
        report_profile="operational_advisory",
    ),
}


class PlaybookRunner:
    """Executes declarative automated CTI playbooks end-to-end."""

    def __init__(
        self,
        engine: KermionEngine,
        framework_analyzer: FrameworkAnalyzer | None = None,
        report_generator: MicroSlotReportGenerator | None = None,
    ) -> None:
        self.engine = engine
        self.framework_analyzer = framework_analyzer or FrameworkAnalyzer()
        self.report_generator = report_generator or MicroSlotReportGenerator()

    def run(
        self,
        playbook: PlaybookSpec,
        seed_type: EntityType,
        seed_value: str,
        title: str | None = None,
        tlp_override: TLPLevel | None = None,
        local_text_input: str | None = None,
        custom_style_profile: StyleProfile | None = None,
        llm_callback: LLMProseCallback | None = None,
        out_dir: str | Path | None = None,
    ) -> PlaybookRunResult:
        # Filter active connectors if playbook constrains allowed_connectors
        original_connectors = dict(self.engine.connectors)
        if playbook.allowed_connectors:
            self.engine.connectors = {
                k: v for k, v in original_connectors.items() if k in playbook.allowed_connectors
            }

        try:
            inv = self.engine.start_investigation(
                title=title or f"{playbook.name}: {seed_value}",
                objective=playbook.objective,
                seed_type=seed_type,
                seed_value=seed_value,
                tlp_level=tlp_override or playbook.default_tlp,
                pap_mode=playbook.default_pap,
                max_hops=playbook.max_hops,
                max_intents=playbook.max_intents,
            )

            for hint in playbook.analyst_hints:
                self.engine.inject_hint(inv.id, hint)

            if local_text_input:
                self.engine.ingest_local_text(inv.id, local_text_input, source_label=f"playbook:{playbook.playbook_id}")

            summary = self.engine.run_autonomous_loop(inv.id)

            # Evaluate all configured built-in & custom analytical frameworks
            fw_results: list[FrameworkEvaluationResult] = []
            for fw_id in playbook.frameworks:
                if fw_id in self.framework_analyzer.registry:
                    fw_results.append(self.framework_analyzer.evaluate(self.engine.store, inv.id, fw_id))

            # Compile FactSheet & generate Zero-Slop Report (custom user profile or built-in archetype)
            factsheet = compile_factsheet_from_store(
                self.engine.store, inv.id, overlaps=summary.silent_overlaps
            )
            profile = custom_style_profile or get_builtin_profile(playbook.report_profile)
            report = self.report_generator.generate(factsheet, profile, llm_callback=llm_callback)

            # Append evaluated framework matrices into final report artifact
            if fw_results:
                fw_md = "\n\n---\n\n" + "\n\n".join(fr.to_markdown() for fr in fw_results)
                report.markdown = report.markdown.rstrip() + fw_md + "\n"

            stix_json = export_stix21_bundle(self.engine.store, inv.id) if playbook.export_stix else None
            nav_json = export_attack_navigator_layer(self.engine.store, inv.id) if playbook.export_navigator else None
            detections = export_detection_scaffolds(self.engine.store, inv.id) if playbook.export_detections else {}

            if out_dir:
                out = Path(out_dir) / inv.id[:8]
                out.mkdir(parents=True, exist_ok=True)
                (out / f"report_{profile.profile_id}.md").write_text(report.markdown, encoding="utf-8")
                if stix_json:
                    (out / "bundle_stix21.json").write_text(stix_json, encoding="utf-8")
                if nav_json:
                    (out / "attack_navigator.json").write_text(nav_json, encoding="utf-8")
                for fname, code in detections.items():
                    (out / fname).write_text(code, encoding="utf-8")

            return PlaybookRunResult(
                playbook_id=playbook.playbook_id,
                summary=summary,
                framework_results=fw_results,
                report=report,
                stix_bundle_json=stix_json,
                navigator_json=nav_json,
                detection_scaffolds=detections,
            )
        finally:
            self.engine.connectors = original_connectors
