"""Kermion CLI — Command-line interface for Phase 0 CTI investigations."""

from __future__ import annotations

import ipaddress
from pathlib import Path
import re

import click

from .ach import ACHEngine, ACHEvidenceItem, ACHHypothesis
from .aliases import AliasResolver
from .connectors.keyless_osint import build_default_keyless_connectors
from .connectors.local_ingest import LocalTextIngestConnector
from .connectors.tier1_osint import build_all_configured_connectors
from .detections.validator import validate_sigma_rule, validate_yara_rule
from .engine import KermionEngine
from .env import load_dotenv_if_present, summarize_configured_keys
from .evals import EvalSuiteRunner
from .evals.runner import render_comparison_markdown
from .llm import LLMRouter, LLMRouterConfig
from .llm_planner import AutonomousLLMPlanner
from .policy import SecurityPolicyEngine
from .exporters import (
    export_attack_navigator_layer,
    export_detection_scaffolds,
    export_markdown_dossier,
    export_stix21_bundle,
    import_stix21_bundle,
)
from .frameworks import (
    BUILTIN_FRAMEWORKS,
    FrameworkAnalyzer,
    extract_custom_framework_from_example,
)
from .hygiene import PivotHygieneEngine
from .mcp_registry import load_mcp_registry
from .mcp_server import KermionMCPServer
from .models import ACHRating, EntityType, PAPMode, TLPLevel
from .org_context import OrgContextProfile, correlate_investigation_to_org, evaluate_ssvc
from .packs.ai_threat_intel import (
    AdversarialAgentTraceAnalyzer,
    build_frontier_ai_threat_pack,
    ingest_trace_report_to_dual_graph,
)
from .packs.counter_ai import build_counter_ai_pack
from .playbooks import BUILTIN_PLAYBOOKS, PlaybookRunner, PlaybookSpec
from .reporting import (
    BUILTIN_STYLE_PROFILES,
    MicroSlotReportGenerator,
    StyleProfile,
    compile_factsheet_from_store,
    extract_style_profile_from_files,
    get_builtin_profile,
    render_interactive_html_report,
)
from .storage import DualGraphStore
from .vti.poc_vetter import FakePoCScanner
from .web.app import create_app


DEFAULT_DB = Path("kermion_data") / "kermion.db"


def detect_seed_type(value: str) -> EntityType:
    val = value.strip()
    if re.fullmatch(r"CVE-\d{4}-\d{4,7}", val, re.I):
        return EntityType.CVE
    if re.fullmatch(r"[a-fA-F0-9]{64}", val):
        return EntityType.SHA256
    if re.fullmatch(r"AS\d+", val, re.I):
        return EntityType.ASN
    try:
        ipaddress.ip_address(val)
        return EntityType.IP
    except ValueError:
        return EntityType.DOMAIN


@click.group()
def main() -> None:
    """Kermion — Order out of Chaos: Autonomous, Evidence-Backed, Dual-Graph CTI & AI Defense Framework."""
    load_dotenv_if_present()


@main.command("env-check")
def env_check() -> None:
    """Display configured API keys (masked safely) and active passive OSINT connectors."""
    loaded = load_dotenv_if_present()
    click.echo(f".env file: {loaded if loaded else 'not found (using shell env only)'}")
    summary = summarize_configured_keys()
    for group, rows in summary.items():
        click.echo(f"\n[{group}]")
        for r in rows:
            mark = "SET    " if r["configured"] else "missing"
            click.echo(f"  [{mark}] {r['var']:<26} — {r['description']}")
    conns = build_all_configured_connectors()
    click.echo(f"\nActive Connectors ({len(conns)}): {', '.join(c.name for c in conns)}")


@main.command()
@click.argument("indicator")
@click.option("--cohosted", default=0, type=int, help="Optional co-hosted domain density count.")
def hygiene(indicator: str, cohosted: int) -> None:
    """Check an IP, domain, or ASN against the deterministic Pivot Hygiene Engine."""
    etype = detect_seed_type(indicator)
    engine = PivotHygieneEngine()
    verdict = engine.evaluate(etype, indicator, context={"cohosted_domain_count": cohosted})
    click.echo(f"Entity:   {etype.value}:{indicator}")
    click.echo(f"Action:   {verdict.action.value.upper()}")
    click.echo(f"Score:    {verdict.pivot_quality_score}/100")
    click.echo(f"Category: {verdict.category}")
    click.echo(f"Reason:   {verdict.reason}")
    if verdict.reroute_suggestions:
        click.echo(f"Reroute:  {', '.join(verdict.reroute_suggestions)}")


@main.command()
@click.argument("seed")
@click.option("--title", default=None, help="Investigation title.")
@click.option("--objective", default="Map adversary infrastructure and gather corroborated evidence.", help="PIR/Goal.")
@click.option("--tlp", type=click.Choice([t.value for t in TLPLevel]), default="CLEAR")
@click.option("--max-hops", default=2, type=int)
@click.option("--max-intents", default=15, type=int)
@click.option("--llm", "llm_model", default=None, help="Optional live LLM model (e.g. gemini/gemini-2.5-flash, openrouter/anthropic/claude-3.5-sonnet, ollama/qwen2.5:14b).")
@click.option("--report-file", type=click.Path(exists=True), default=None, help="Optional local threat report/PDF/DOCX/HTML/sandbox JSON file to ingest before live pivoting.")
@click.option("--seeds-file", type=click.Path(exists=True), default=None, help="Optional newline/CSV/JSON file with batch multi-seed IOCs.")
@click.option("--stix-file", type=click.Path(exists=True), default=None, help="Optional STIX 2.1 JSON bundle to import before pivoting.")
@click.option("--mcp-config", type=click.Path(exists=True), default=None, help="Optional mcp_servers.json to connect vetted internal/external MCP tools.")
@click.option("--allow-internal-assets", is_flag=True, default=False, help="Keep corporate RFC1918 IPs in graph (internal MCP only; NEVER sent to external OSINT).")
@click.option("--style", default="campaign_attribution", help="Report archetype for anti-slop Markdown report.")
@click.option("--ml-guard/--regex-guard", default=True, help="Use Cascaded ML Prompt-Injection Classifier (default: enabled).")
@click.option("--db", default=str(DEFAULT_DB), help="SQLite DB path.")
@click.option("--out-dir", default="kermion_exports", help="Directory for exported dossier/STIX/rules.")
def investigate(
    seed: str,
    title: str | None,
    objective: str,
    tlp: str,
    max_hops: int,
    max_intents: int,
    llm_model: str | None,
    report_file: str | None,
    seeds_file: str | None,
    stix_file: str | None,
    mcp_config: str | None,
    allow_internal_assets: bool,
    style: str,
    ml_guard: bool,
    db: str,
    out_dir: str,
) -> None:
    """Run a passive autonomous Dual-Graph CTI investigation (supports PDF/DOCX/HTML/CAPE, multi-seed, STIX 2.1 & live MCP)."""
    import json as _json

    from .mcp_registry import MCPToolGateway, MCPToolPinStore
    from .mcp_transport import LiveMCPManager

    store = DualGraphStore(db)
    mcp_mgr: LiveMCPManager | None = None
    try:
        router: LLMRouter | None = None
        planner: AutonomousLLMPlanner | None = None
        if llm_model:
            cfg = LLMRouterConfig.from_env()
            cfg.planner_model = llm_model
            cfg.ach_model = llm_model
            cfg.fast_model = llm_model
            router = LLMRouter(config=cfg)
            planner = AutonomousLLMPlanner(router=router)

        policy = SecurityPolicyEngine(use_ml_cascade=ml_guard, stage2_router=router)
        hygiene_eng = PivotHygieneEngine(allow_internal_assets=allow_internal_assets)
        connectors = build_all_configured_connectors()

        if mcp_config:
            reg = load_mcp_registry(mcp_config)
            gw = MCPToolGateway(servers=reg, pin_store=MCPToolPinStore(), policy=policy)
            mcp_mgr = LiveMCPManager(gateway=gw)
            for srv_id in reg:
                adapters, warns = mcp_mgr.build_vetted_adapters(srv_id, auto_pin_tofu=False)
                connectors.extend(adapters)
                for w in warns:
                    click.echo(f"[MCP WARN] {w}")
            click.echo(f"Attached {len(reg)} MCP server(s) from '{mcp_config}'.")

        engine = KermionEngine(
            store=store,
            connectors=connectors,
            hygiene=hygiene_eng,
            policy=policy,
            llm_planner=planner,
        )
        seed_type = detect_seed_type(seed)
        inv = engine.start_investigation(
            title=title or f"Investigation {seed}",
            objective=objective,
            seed_type=seed_type,
            seed_value=seed,
            tlp_level=TLPLevel(tlp),
            pap_mode=PAPMode.PASSIVE_ONLY,
            max_hops=max_hops,
            max_intents=max_intents,
        )
        if report_file:
            ing_stats = engine.ingest_file(inv.id, report_file)
            click.echo(
                f"Ingested {ing_stats['entities_extracted']} observable(s) & "
                f"{ing_stats['relationships_extracted']} link(s) from '{Path(report_file).name}'."
            )
        if seeds_file:
            raw_s = Path(seeds_file).read_text(encoding="utf-8", errors="ignore").strip()
            vals: list[str] = []
            if raw_s.startswith("["):
                vals = [str(x).strip() for x in _json.loads(raw_s) if str(x).strip()]
            else:
                for ln in raw_s.splitlines():
                    tok = ln.split(",")[0].strip()
                    if tok and not tok.startswith("#") and tok.lower() not in ("ioc", "indicator", "value"):
                        vals.append(tok)
            parsed_seeds = [(detect_seed_type(v), v) for v in vals]
            cnt_s = engine.ingest_seeds(inv.id, parsed_seeds, source_label=Path(seeds_file).name)
            click.echo(f"Ingested {cnt_s} batch seed(s) from '{Path(seeds_file).name}'.")
        if stix_file:
            stix_stats = import_stix21_bundle(
                store,
                inv.id,
                Path(stix_file).read_text(encoding="utf-8"),
                source_label=Path(stix_file).name,
            )
            click.echo(
                f"Imported STIX 2.1 bundle '{Path(stix_file).name}': "
                f"{stix_stats['entities_imported']} entities, {stix_stats['relationships_imported']} relationships."
            )

        summary = engine.run_autonomous_loop(inv.id)
        out_path = Path(out_dir) / inv.id[:8]
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "dossier.md").write_text(
            export_markdown_dossier(store, inv.id, overlaps=summary.silent_overlaps), encoding="utf-8"
        )
        (out_path / "bundle_stix21.json").write_text(export_stix21_bundle(store, inv.id), encoding="utf-8")
        (out_path / "attack_navigator.json").write_text(export_attack_navigator_layer(store, inv.id), encoding="utf-8")
        for fname, content in export_detection_scaffolds(store, inv.id).items():
            (out_path / fname).write_text(content, encoding="utf-8")

        profile = StyleProfile.load_file(style) if Path(style).exists() else get_builtin_profile(style)
        ach_eval = None
        rep = None
        if router is not None:
            ach_eval = planner.generate_devils_advocate_ach(store, inv.id) if planner else None
            fs = compile_factsheet_from_store(store, inv.id, ach=ach_eval, overlaps=summary.silent_overlaps)
            rep = MicroSlotReportGenerator().generate(fs, profile, llm_callback=router.make_report_callback(TLPLevel(tlp)))
            (out_path / f"report_{profile.profile_id}.md").write_text(rep.markdown, encoding="utf-8")
            if ach_eval:
                ach_lines = ["# Devil's Advocate ACH Matrix", ""]
                for hyp, pen in ach_eval.ranked_hypotheses:
                    ach_lines.append(f"- **{hyp.code}** (`penalty={pen:.3f}`): {hyp.statement}")
                (out_path / "ach_analysis.md").write_text("\n".join(ach_lines) + "\n", encoding="utf-8")

        # Always emit a self-contained air-gapped interactive HTML dossier for 1-click browser review
        (out_path / "report_interactive.html").write_text(
            render_interactive_html_report(store, inv.id, report=rep, ach=ach_eval, profile=profile),
            encoding="utf-8",
        )

        click.echo(f"Completed investigation {inv.id} [{summary.investigation.status}] using {len(connectors)} connectors")
        click.echo(
            f"Entities={summary.entities_count} | Rels={summary.relationships_count} | "
            f"Receipts={summary.receipts_count} | HygieneBlocks={summary.hygiene_interventions} | "
            f"PolicyBlocks={summary.policy_blocks} | Overlaps={len(summary.silent_overlaps)}"
        )
        if router is not None:
            click.echo(
                f"LLM FinOps ({llm_model}): calls={router.budget.calls_made}, "
                f"tokens={router.budget.total_tokens_used}, cost=${router.budget.estimated_cost_usd:.4f}, "
                f"latency={router.budget.total_latency_ms:.0f}ms"
            )
        click.echo(f"Exports written to: {out_path.resolve()}")
    finally:
        if mcp_mgr is not None:
            mcp_mgr.close_all()
        store.close()


@main.command()
@click.argument("report_file", type=click.Path(exists=True))
@click.option("--title", default="Local Threat Report Triage")
@click.option("--tlp", type=click.Choice([t.value for t in TLPLevel]), default="AMBER")
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--out-dir", default="kermion_exports")
def ingest(report_file: str, title: str, tlp: str, db: str, out_dir: str) -> None:
    """Ingest a local PDF/DOCX/HTML/sandbox JSON/STIX 2.1/text report safely offline (supports TLP:RED)."""
    store = DualGraphStore(db)
    try:
        engine = KermionEngine(store=store)
        inv = engine.start_investigation(
            title=title,
            objective=f"Offline quarantined ingestion of {Path(report_file).name}",
            seed_type=EntityType.CAMPAIGN,
            seed_value=title,
            tlp_level=TLPLevel(tlp),
            pap_mode=PAPMode.PASSIVE_ONLY,
        )
        p = Path(report_file)
        if p.suffix.lower() == ".json":
            import json as _json

            raw_obj = _json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw_obj, dict) and raw_obj.get("type") == "bundle" and isinstance(raw_obj.get("objects"), list):
                stix_res = import_stix21_bundle(store, inv.id, raw_obj, source_label=p.name)
                count = stix_res["entities_imported"]
            else:
                count = engine.ingest_file(inv.id, p)["entities_extracted"]
        else:
            count = engine.ingest_file(inv.id, p)["entities_extracted"]
        overlaps = store.find_silent_overlaps(inv.id)
        out_path = Path(out_dir) / inv.id[:8]
        out_path.mkdir(parents=True, exist_ok=True)
        (out_path / "dossier.md").write_text(
            export_markdown_dossier(store, inv.id, overlaps=overlaps), encoding="utf-8"
        )
        (out_path / "bundle_stix21.json").write_text(export_stix21_bundle(store, inv.id), encoding="utf-8")
        (out_path / "attack_navigator.json").write_text(export_attack_navigator_layer(store, inv.id), encoding="utf-8")
        for fname, content in export_detection_scaffolds(store, inv.id).items():
            (out_path / fname).write_text(content, encoding="utf-8")
        click.echo(f"Ingested {count} observables into {inv.id} (TLP:{tlp}). Overlaps={len(overlaps)}")
        click.echo(f"Exports written to: {out_path.resolve()}")
    finally:
        store.close()


@main.command("ach-demo")
def ach_demo() -> None:
    """Run an offline demonstration of ACH diagnosticity + Linchpin sensitivity flip-test."""
    hyps = [
        ACHHypothesis("H1", "Targeted Financial Phishing / Stealer Syndicate (Crimeware)"),
        ACHHypothesis("H2", "State-Sponsored Espionage Intrusion Set (APT)", is_devils_advocate=True),
        ACHHypothesis("H3", "Shared Bulletproof Hosting Coincidence (Unrelated)", is_devils_advocate=True),
    ]
    ev = [
        ACHEvidenceItem(
            "E1",
            "Uses Let's Encrypt TLS certificate (generic)",
            "A2",
            {"H1": ACHRating.C, "H2": ACHRating.C, "H3": ACHRating.C},
        ),
        ACHEvidenceItem(
            "E2",
            "Extracted stealer config exfiltrates directly to commercial Telegram Bot API + banking cookie filter",
            "B2",
            {"H1": ACHRating.CC, "H2": ACHRating.II, "H3": ACHRating.I},
        ),
        ACHEvidenceItem(
            "E3",
            "No lateral movement or custom implant observed ('dog that didn't bark' for APT)",
            "B2",
            {"H1": ACHRating.C, "H2": ACHRating.ABSENT_I, "H3": ACHRating.N},
        ),
        ACHEvidenceItem(
            "E4",
            "Same rare Telegram Bot Token reused across 3 prior banking phishing kits",
            "A1",
            {"H1": ACHRating.CC, "H2": ACHRating.I, "H3": ACHRating.II},
        ),
    ]
    res = ACHEngine().evaluate(hyps, ev)
    click.echo("=== ACH Evaluation ===")
    for hyp, score in res.ranked_hypotheses:
        click.echo(f"  {hyp.code} [penalty={score:.3f}]: {hyp.statement}")
    click.echo(f"Low-diagnosticity noise ignored: {res.low_diagnosticity_noise}")
    click.echo(f"Linchpins found: {len(res.linchpins)}")
    for lp in res.linchpins:
        click.echo(f"  * {lp.explanation}")


@main.command("audit-verify")
@click.option("--db", default=str(DEFAULT_DB))
def audit_verify(db: str) -> None:
    """Verify the SHA-256 cryptographic integrity of the append-only audit ledger."""
    store = DualGraphStore(db)
    try:
        ok, count, msg = store.verify_audit_chain()
        click.echo(f"{'PASS' if ok else 'FAIL'}: {msg}")
        if not ok:
            raise SystemExit(1)
    finally:
        store.close()


@main.command("mcp-validate")
@click.argument("config_file", type=click.Path(exists=True))
def mcp_validate(config_file: str) -> None:
    """Validate an MCP server registry file (secrets lint, TLP caps, Admiralty & ACLs)."""
    servers = load_mcp_registry(config_file)
    click.echo(f"Valid MCP registry ({len(servers)} server(s)):")
    for sid, srv in servers.items():
        click.echo(
            f"  - {sid}: transport={srv.transport}, zone={srv.network_zone}, "
            f"tlp_max={srv.tlp_max.value}, admiralty={srv.admiralty_reliability}, "
            f"passive_only={srv.passive_only}, pin_mode={srv.schema_pin_mode}"
        )


@main.command("extract-style")
@click.argument("example_files", nargs=-1, required=True, type=click.Path(exists=True))
@click.option("--profile-id", required=True)
@click.option("--name", required=True)
@click.option("--out", required=True, help="Output path for extracted StyleProfile JSON.")
def extract_style(example_files: tuple[str, ...], profile_id: str, name: str, out: str) -> None:
    """Learn a custom reusable StyleProfile from 1..N of your own example reports (.md/.txt/.docx)."""
    profile = extract_style_profile_from_files(list(example_files), profile_id=profile_id, name=name)
    saved = profile.save_json(out)
    click.echo(f"Extracted StyleProfile '{profile.profile_id}' ({len(profile.sections)} sections) -> {saved}")


@main.command("extract-framework")
@click.argument("example_file", type=click.Path(exists=True))
@click.option("--framework-id", required=True)
@click.option("--name", required=True)
@click.option("--out", required=True, help="Output path for extracted AnalysisFrameworkSpec JSON.")
def extract_framework(example_file: str, framework_id: str, name: str, out: str) -> None:
    """Scaffold a custom organizational analysis framework from a filled example analysis (.md/.txt)."""
    text = Path(example_file).read_text(encoding="utf-8")
    spec = extract_custom_framework_from_example(text, framework_id=framework_id, name=name)
    saved = spec.save_json(out)
    click.echo(f"Extracted Custom Framework '{spec.framework_id}' ({len(spec.dimensions)} dimensions) -> {saved}")


@main.command("report")
@click.argument("investigation_id")
@click.option("--style", default="campaign_attribution", help="Built-in profile ID or path to custom StyleProfile JSON.")
@click.option("--format", "fmt", type=click.Choice(["markdown", "html"]), default="markdown", help="Output format (markdown or standalone air-gapped interactive HTML).")
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--out", default=None, help="Optional output file path (.md or .html).")
def generate_report(investigation_id: str, style: str, fmt: str, db: str, out: str | None) -> None:
    """Compile a zero-slop report (Markdown or interactive HTML) from a stored investigation."""
    store = DualGraphStore(db)
    try:
        profile = StyleProfile.load_file(style) if Path(style).exists() else get_builtin_profile(style)
        fs = compile_factsheet_from_store(store, investigation_id)
        rep = MicroSlotReportGenerator().generate(fs, profile)
        rendered = (
            render_interactive_html_report(store, investigation_id, report=rep, profile=profile)
            if fmt == "html"
            else rep.markdown
        )
        if out:
            out_p = Path(out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote {fmt} report ({profile.profile_id}, score={rep.overall_quality_score}/100) -> {out_p.resolve()}")
        else:
            click.echo(rendered)
    finally:
        store.close()


@main.command("list-modules")
def list_modules() -> None:
    """List built-in reporting styles, analytical frameworks, and automated playbooks."""
    click.echo("Built-in Report Styles:")
    for pid, prof in BUILTIN_STYLE_PROFILES.items():
        click.echo(f"  - {pid:<24} [{prof.mitre_goal}] {prof.name}")
    click.echo("\nBuilt-in Analytical Frameworks:")
    for fid, fw in BUILTIN_FRAMEWORKS.items():
        click.echo(f"  - {fid:<24} {fw.name}")
    click.echo("\nBuilt-in Automated Playbooks:")
    for pbid, pb in BUILTIN_PLAYBOOKS.items():
        click.echo(f"  - {pbid:<24} {pb.name}")


@main.command("playbook-run")
@click.argument("playbook_ref")
@click.argument("seed")
@click.option("--report-file", type=click.Path(exists=True), default=None, help="Optional local text/report input.")
@click.option("--style-file", type=click.Path(exists=True), default=None, help="Optional custom StyleProfile JSON.")
@click.option("--framework-file", type=click.Path(exists=True), default=None, help="Optional custom org framework JSON.")
@click.option("--tlp", type=click.Choice([t.value for t in TLPLevel]), default=None)
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--out-dir", default="kermion_exports")
def playbook_run(
    playbook_ref: str,
    seed: str,
    report_file: str | None,
    style_file: str | None,
    framework_file: str | None,
    tlp: str | None,
    db: str,
    out_dir: str,
) -> None:
    """Run an automated CTI investigation playbook end-to-end."""
    pb = PlaybookSpec.load_file(playbook_ref) if Path(playbook_ref).exists() else BUILTIN_PLAYBOOKS[playbook_ref]
    store = DualGraphStore(db)
    try:
        engine = KermionEngine(store=store, connectors=build_default_keyless_connectors())
        analyzer = FrameworkAnalyzer()
        if framework_file:
            custom_fw = analyzer.load_and_register(framework_file)
            if custom_fw.framework_id not in pb.frameworks:
                pb.frameworks.append(custom_fw.framework_id)
        custom_style = StyleProfile.load_file(style_file) if style_file else None
        local_txt = Path(report_file).read_text(encoding="utf-8") if report_file else None

        res = PlaybookRunner(engine=engine, framework_analyzer=analyzer).run(
            playbook=pb,
            seed_type=detect_seed_type(seed),
            seed_value=seed,
            tlp_override=TLPLevel(tlp) if tlp else None,
            local_text_input=local_txt,
            custom_style_profile=custom_style,
            out_dir=out_dir,
        )
        click.echo(
            f"Playbook '{res.playbook_id}' finished [{res.summary.investigation.status}] | "
            f"Report quality={res.report.overall_quality_score}/100 | "
            f"Frameworks evaluated={len(res.framework_results)} | Out={out_dir}/{res.summary.investigation.id[:8]}"
        )
    finally:
        store.close()


@main.command()
@click.option("--host", default="127.0.0.1", help="Bind address (default strictly loopback 127.0.0.1).")
@click.option("--port", default=8787, type=int)
@click.option("--db", default=str(DEFAULT_DB), help="SQLite WAL path or PostgreSQL 16 DSN (postgresql://...) for Team Mode.")
@click.option("--live-connectors", is_flag=True, default=False, help="Enable all configured live passive OSINT API connectors.")
@click.option("--llm", "llm_model", default=None, help="Optional LLM model for live report studio (e.g. gemini/gemini-flash-latest).")
def serve(host: str, port: int, db: str, live_connectors: bool, llm_model: str | None) -> None:
    """Launch the local Dual-Graph Case Cockpit & Multi-Analyst Team Mode Console."""
    app = create_app(db_path=db, enable_live_connectors=live_connectors, llm_model=llm_model)
    tok = app.config["KERMION_TOKEN"]
    click.echo(f"Kermion Case Cockpit starting at http://{host}:{port}/?token={tok}")
    click.echo(f"Setup token (X-Kermion-Token): {tok}")
    app.run(host=host, port=port, debug=False, threaded=True)


@main.command("mcp-serve")
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--tlp-max", type=click.Choice([t.value for t in TLPLevel]), default="GREEN")
@click.option("--live-connectors/--offline", default=True, help="Enable configured passive OSINT connectors (disable with --offline for air-gapped TLP:RED).")
def mcp_serve(db: str, tlp_max: str, live_connectors: bool) -> None:
    """Run Kermion as a Zero-LLM-Key stdio MCP Server v2 for Claude Code Enterprise, Gemini CLI, or Cursor."""
    load_dotenv_if_present()
    store = DualGraphStore(db)
    try:
        KermionMCPServer(
            store=store,
            tlp_max=TLPLevel(tlp_max),
            enable_live_connectors=live_connectors,
        ).serve_stdio()
    finally:
        store.close()


@main.command("poc-scan")
@click.argument("target_path", type=click.Path(exists=True))
def poc_scan(target_path: str) -> None:
    """Audit a downloaded CVE PoC file or repository for trojanized malware before running it."""
    p = Path(target_path)
    scanner = FakePoCScanner()
    res = scanner.scan_directory(p) if p.is_dir() else scanner.scan_text(p.read_text(encoding="utf-8", errors="ignore"), p.name)
    click.echo(f"Verdict: {res.verdict} (risk_score={res.risk_score}/100, files={res.files_scanned})")
    for f in res.findings:
        click.echo(f"  [{f.severity}] {f.file_path}:{f.line_number or '-'} ({f.rule_id}) — {f.summary}")


@main.command("alias")
@click.argument("name")
def alias_lookup(name: str) -> None:
    """Resolve threat actor or malware aliases across MITRE/Microsoft/CrowdStrike/Mandiant."""
    cluster = AliasResolver().resolve(name)
    if not cluster:
        click.echo(f"No canonical match for '{name}'.")
        return
    click.echo(f"Canonical: {cluster.canonical_name} ({cluster.entity_kind}, MITRE={cluster.mitre_id or '—'})")
    click.echo(f"Motivation: {cluster.motivation}")
    click.echo(f"Aliases: {', '.join(cluster.aliases)}")


@main.command("ssvc")
@click.argument("cve")
@click.option("--kev", is_flag=True, default=False)
@click.option("--epss", default=0.0, type=float)
@click.option("--poc", is_flag=True, default=False)
@click.option("--automatable", is_flag=True, default=False)
@click.option("--impact", type=click.Choice(["partial", "total"]), default="partial")
@click.option("--mission", type=click.Choice(["minimal", "support", "essential"]), default="support")
def ssvc_cmd(cve: str, kev: bool, epss: float, poc: bool, automatable: bool, impact: str, mission: str) -> None:
    """Evaluate CISA/CERT-CC SSVC prioritization action (Track / Track* / Attend / Act)."""
    dec = evaluate_ssvc(cve, in_cisa_kev=kev, epss_score=epss, has_public_poc=poc, automatable=automatable, technical_impact=impact, mission_prevalence=mission)
    click.echo(f"{dec.cve} -> SSVC Action: {dec.action}")
    click.echo(dec.rationale)


@main.command("validate-sigma")
@click.argument("sigma_file", type=click.Path(exists=True))
def validate_sigma_cmd(sigma_file: str) -> None:
    """Validate a Sigma rule and transpile to Splunk SPL, Sentinel KQL & Elastic ES|QL."""
    res = validate_sigma_rule(Path(sigma_file).read_text(encoding="utf-8"))
    click.echo(f"Valid: {res.valid} ({res.compiler_used})")
    for err in res.errors:
        click.echo(f"  ERROR: {err}")
    for name, q in res.transpiled_queries.items():
        click.echo(f"\n--- {name} ---\n{q}")


@main.command("list-packs")
def list_packs() -> None:
    """List installed Defensive Domain Packs (Blue Team & Frontier AI Expansion)."""
    for pack in (build_counter_ai_pack(), build_frontier_ai_threat_pack()):
        click.echo(f"- {pack.pack_id} [{pack.discipline}] v{pack.version}: {pack.name} ({len(pack.sigma_rules)} Sigma rules)")


@main.command("trace-scan")
@click.argument("trace_file", type=click.Path(exists=True))
@click.option("--out", default=None, help="Optional Markdown forensics report output path.")
@click.option("--db", default=None, help="Optional Dual-Graph SQLite DB path to persist findings with SHA-256 receipts.")
def trace_scan_cmd(trace_file: str, out: str | None, db: str | None) -> None:
    """Audit an AI Agent / MCP execution trace (.json/.jsonl) for prompt-injection hijacks, exfil & sandbox escapes."""
    analyzer = AdversarialAgentTraceAnalyzer()
    session_id, events = analyzer.load_trace_file(trace_file)
    report = analyzer.analyze_events(events, session_id=session_id)
    md = report.to_markdown()

    if db:
        store = DualGraphStore(db)
        try:
            engine = KermionEngine(store=store)
            inv = engine.start_investigation(
                title=f"Agent Trace Forensics: {session_id}",
                objective="Audit AI agent / MCP execution trace against MITRE ATLAS & DeepMind FSF.",
                seed_type=EntityType.CAMPAIGN,
                seed_value=session_id,
            )
            bridged = ingest_trace_report_to_dual_graph(store, inv.id, report)
            click.echo(
                f"Persisted to Dual-Graph ({inv.id[:8]}): receipts={bridged['receipts_minted']}, "
                f"entities={bridged['entities_linked']}, facts={bridged['facts_added']}"
            )
        finally:
            store.close()

    if out:
        out_p = Path(out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(md, encoding="utf-8")
        click.echo(f"Wrote Frontier AI trace forensics ({report.fsf_risk_tier}, score={report.risk_score}/100) -> {out_p.resolve()}")
    else:
        click.echo(md)


@main.command("eval")
@click.option(
    "--track",
    type=click.Choice(
        ["all", "prompt_injection", "ioc_extraction", "pivot_hygiene", "replay", "sidecar_ablation", "misuse_evasion", "unc_clustering", "external_noisy"]
    ),
    default="all",
    help="Evaluation track to execute.",
)
@click.option(
    "--profile",
    type=click.Choice(["baseline_regex", "ml_cascade", "compare"]),
    default="ml_cascade",
    help="Detector profile to evaluate (or side-by-side compare).",
)
@click.option(
    "--stage2-llm",
    "--llm",
    "stage2_llm",
    default=None,
    help="Optional live LLM model for Stage-2 external_noisy verification OR Track E live head-to-head ablation.",
)
@click.option("--format", "fmt", type=click.Choice(["markdown", "json"]), default="markdown")
@click.option("--out", default=None, help="Optional output file path for scorecard.")
def eval_cmd(track: str, profile: str, stage2_llm: str | None, fmt: str, out: str | None) -> None:
    """Run quantitative evaluation harness (curated 76-case suite OR 120-case external noisy ML benchmark)."""
    if track == "external_noisy":
        import json as _json

        from .evals import evaluate_external_noisy_profile, render_external_noisy_scorecard

        profiles_out = []
        if profile in ("baseline_regex", "compare"):
            profiles_out.append(evaluate_external_noisy_profile("baseline_v0_regex", SecurityPolicyEngine(use_ml_cascade=False)))
        if profile in ("ml_cascade", "compare"):
            profiles_out.append(evaluate_external_noisy_profile("stage1_ml_offline", SecurityPolicyEngine(use_ml_cascade=True)))
        if stage2_llm:
            cfg = LLMRouterConfig.from_env()
            cfg.fast_model = stage2_llm
            cfg.planner_model = stage2_llm
            router = LLMRouter(config=cfg)
            profiles_out.append(
                evaluate_external_noisy_profile(
                    f"cascade_2stage ({stage2_llm})",
                    SecurityPolicyEngine(use_ml_cascade=True, stage2_router=router),
                )
            )
        if fmt == "json":
            rendered = _json.dumps([p.__dict__ for p in profiles_out], indent=2, ensure_ascii=False)
        else:
            rendered = render_external_noisy_scorecard(profiles_out)
        if out:
            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote external noisy benchmark scorecard -> {out_path.resolve()}")
        else:
            click.echo(rendered)
        return

    if track == "replay":
        import json as _json

        from .evals import run_replay_benchmark

        rep_d = run_replay_benchmark()
        rendered = _json.dumps(rep_d.to_dict(), indent=2) if fmt == "json" else rep_d.to_markdown()
        if out:
            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote Track D replay scorecard -> {out_path.resolve()}")
        else:
            click.echo(rendered)
        if rep_d.scenarios_passed < rep_d.scenarios_total:
            raise SystemExit(1)
        return

    if track == "sidecar_ablation":
        import json as _json

        from .evals import run_sidecar_ablation

        router_e: LLMRouter | None = None
        if stage2_llm:
            cfg_e = LLMRouterConfig.from_env()
            cfg_e.fast_model = stage2_llm
            cfg_e.planner_model = stage2_llm
            cfg_e.ach_model = stage2_llm
            router_e = LLMRouter(config=cfg_e)
        rep_e = run_sidecar_ablation(llm_router=router_e, model_label=stage2_llm)
        rendered = _json.dumps(rep_e.to_dict(), indent=2, ensure_ascii=False) if fmt == "json" else rep_e.to_markdown()
        if out:
            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote Track E sidecar ablation scorecard -> {out_path.resolve()}")
        else:
            click.echo(rendered)
        if rep_e.sidecar.scenarios_passed < rep_e.sidecar.scenarios_total:
            raise SystemExit(1)
        return

    if track == "misuse_evasion":
        import json as _json

        from .evals import run_misuse_evasion_benchmark

        rep_f = run_misuse_evasion_benchmark()
        rendered = _json.dumps(rep_f.to_dict(), indent=2, ensure_ascii=False) if fmt == "json" else rep_f.to_markdown()
        if out:
            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote Track F misuse evasion scorecard -> {out_path.resolve()}")
        else:
            click.echo(rendered)
        tier2 = next((t for t in rep_f.tiers if t.tier_id == "tier2_cross_account_sharding"), None)
        if tier2 is None or tier2.fpr_hard_negatives > 0.0 or tier2.recall_r1_to_r5 < 0.90:
            raise SystemExit(1)
        return

    if track == "unc_clustering":
        import json as _json

        from .evals import run_unc_clustering_benchmark

        rep_g = run_unc_clustering_benchmark()
        rendered = _json.dumps(rep_g.to_dict(), indent=2, ensure_ascii=False) if fmt == "json" else rep_g.to_markdown()
        if out:
            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered, encoding="utf-8")
            click.echo(f"Wrote Track G UNC clustering scorecard -> {out_path.resolve()}")
        else:
            click.echo(rendered)
        if rep_g.valid_merge_precision < 1.0 or rep_g.false_merge_rate > 0.0:
            raise SystemExit(1)
        return

    tracks = None if track == "all" else [track]

    def _run_baseline():
        pol = SecurityPolicyEngine(use_ml_cascade=False)
        ing = LocalTextIngestConnector(policy=pol, context_aware=False)
        return EvalSuiteRunner(policy=pol, ingestor=ing, detector_profile="baseline_v0_regex").run_all(tracks=tracks)

    def _run_ml():
        pol = SecurityPolicyEngine(use_ml_cascade=True)
        ing = LocalTextIngestConnector(policy=pol, context_aware=True)
        return EvalSuiteRunner(policy=pol, ingestor=ing, detector_profile="v1_ml_cascade").run_all(tracks=tracks)

    if profile == "compare":
        b_rep = _run_baseline()
        u_rep = _run_ml()
        if fmt == "json":
            import json as _json

            rendered = _json.dumps({"baseline": b_rep.to_dict(), "upgraded": u_rep.to_dict()}, indent=2, ensure_ascii=False)
        else:
            rendered = render_comparison_markdown(b_rep, u_rep) + "\n---\n\n" + u_rep.to_markdown()
    elif profile == "baseline_regex":
        rep = _run_baseline()
        rendered = rep.to_json() if fmt == "json" else rep.to_markdown()
    else:
        rep = _run_ml()
        rendered = rep.to_json() if fmt == "json" else rep.to_markdown()

    if out:
        out_path = Path(out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote evaluation scorecard ({profile}) -> {out_path.resolve()}")
    else:
        click.echo(rendered)


@main.command("hunt-ai")
@click.option("--parquet", "parquet_path", type=click.Path(exists=True), default=None, help="Existing Parquet telemetry file to hunt.")
@click.option("--rows", default=100_000, type=int, help="Synthetic benchmark rows to generate when --parquet is omitted (e.g. 1000000).")
@click.option("--seed", default=42, type=int, help="Deterministic seed for synthetic Parquet generation.")
@click.option("--out", default=None, help="Optional Markdown scorecard output file path.")
@click.option("--export-bigquery", default=None, help="Optional directory to export BigQuery Standard SQL (.sql) files.")
@click.option("--keep-parquet", default=None, help="Optional path to save generated synthetic Parquet file.")
@click.option("--db", default=None, help="Optional Dual-Graph SQLite DB path to ingest confirmed SQL hunt hits.")
def hunt_ai_cmd(
    parquet_path: str | None,
    rows: int,
    seed: int,
    out: str | None,
    export_bigquery: str | None,
    keep_parquet: str | None,
    db: str | None,
) -> None:
    """Hunt Frontier AI abuse (Model Extraction, Jailbreak Fuzzing, Cyber-Ops, Key Hijack) over Parquet via DuckDB SQL."""
    import tempfile

    from .telemetry import (
        DuckDBTelemetryHunter,
        export_bigquery_sql_bundle,
        generate_ai_telemetry_parquet,
        ingest_hunt_findings_to_dual_graph,
        render_hunt_scorecard_markdown,
    )

    temp_dir: tempfile.TemporaryDirectory[str] | None = None
    try:
        if parquet_path is None:
            if keep_parquet:
                pq_target = Path(keep_parquet)
            else:
                temp_dir = tempfile.TemporaryDirectory(prefix="kermion_ai_hunt_")
                pq_target = Path(temp_dir.name) / f"ai_api_logs_{rows}.parquet"
            ds = generate_ai_telemetry_parquet(pq_target, total_rows=rows, seed=seed)
            click.echo(
                f"Generated {ds.total_rows:,} AI API log rows ({ds.file_size_mb:.2f} MB ZSTD Parquet) "
                f"in {ds.generation_seconds:.2f}s"
            )
            target_file = ds.parquet_path
        else:
            target_file = Path(parquet_path)

        hunter = DuckDBTelemetryHunter()
        report = hunter.run_parquet_suite(target_file, run_recursive_pivot=True)
        md = render_hunt_scorecard_markdown(report)

        if export_bigquery:
            files = export_bigquery_sql_bundle(export_bigquery)
            click.echo(f"Exported {len(files)} BigQuery Standard SQL playbooks -> {Path(export_bigquery).resolve()}")

        if db:
            store = DualGraphStore(db)
            try:
                engine = KermionEngine(store=store)
                inv = engine.start_investigation(
                    title=f"AI Telemetry SQL Hunt ({target_file.name})",
                    objective="Hunt Model Extraction, Jailbreak Fuzzing, Cyber-Ops Misuse, and Hijacked API Keys.",
                    seed_type=EntityType.DOMAIN,
                    seed_value="ai-telemetry.local",
                )
                bridged = ingest_hunt_findings_to_dual_graph(store, inv.id, report)
                click.echo(
                    f"Ingested into Dual-Graph ({inv.id[:8]}): receipts={bridged['receipts_minted']}, "
                    f"entities={bridged['entities_linked']}, facts={bridged['facts_added']}"
                )
            finally:
                store.close()

        if out:
            out_p = Path(out)
            out_p.parent.mkdir(parents=True, exist_ok=True)
            out_p.write_text(md, encoding="utf-8")
            click.echo(f"Wrote SQL hunting scorecard -> {out_p.resolve()}")
        else:
            click.echo(md)
    finally:
        if temp_dir is not None:
            temp_dir.cleanup()


@main.command("compile-mitigations")
@click.option("--incident", required=True, help="Incident or evasion campaign name (e.g. 'mcp_schema_smuggling_01').")
@click.option(
    "--attack-file",
    type=click.Path(exists=True),
    required=True,
    help="Text file with one confirmed adversarial prompt/evasion payload per line (or JSON list of strings).",
)
@click.option("--benign-file", type=click.Path(exists=True), default=None, help="Optional benign hard-negative file.")
@click.option("--block-tool", "blocked_tools", multiple=True, help="Optional MCP tool name(s) to block in guardrail policy.")
@click.option("--out-dir", default="kermion_exports/mitigations", help="Output directory for compiled mitigation bundle.")
def compile_mitigations_cmd(
    incident: str,
    attack_file: str,
    benign_file: str | None,
    blocked_tools: tuple[str, ...],
    out_dir: str,
) -> None:
    """Closed-Loop AI Mitigation Compiler (CF-075): patch Stage-1 ML, run Before/After regression diff & emit Sigma/MCP policies."""
    import json as _json

    from .ml import ClosedLoopMitigationCompiler

    def _load_lines(path: str) -> list[str]:
        raw = Path(path).read_text(encoding="utf-8", errors="ignore").strip()
        if raw.startswith("["):
            data = _json.loads(raw)
            return [str(x) for x in data if str(x).strip()]
        return [ln.strip() for ln in raw.splitlines() if ln.strip() and not ln.strip().startswith("#")]

    attacks = _load_lines(attack_file)
    benigns = _load_lines(benign_file) if benign_file else []

    compiler = ClosedLoopMitigationCompiler()
    bundle = compiler.compile(
        incident_name=incident,
        confirmed_attack_samples=attacks,
        benign_hard_negatives=benigns,
        blocked_mcp_tools=list(blocked_tools),
    )
    written = compiler.write_bundle(bundle, out_dir)
    click.echo(bundle.markdown_report)
    click.echo(f"Written {len(written)} mitigation artifacts to: {Path(out_dir).resolve()}")


@main.command("mcp-pin")
@click.argument("config_path", type=click.Path(exists=True))
@click.option("--lockfile", default=".kermion/mcp.lock.json", help="Path to MCP SHA-256 lockfile.")
def mcp_pin_cmd(config_path: str, lockfile: str) -> None:
    """Connect to configured MCP servers, scan tools for poisoning, and TOFU-pin verified manifests to lockfile."""
    from .mcp_registry import MCPToolGateway, MCPToolPinStore
    from .mcp_transport import LiveMCPManager

    reg = load_mcp_registry(config_path)
    pin_store = MCPToolPinStore(lockfile)
    gw = MCPToolGateway(servers=reg, pin_store=pin_store)
    mgr = LiveMCPManager(gateway=gw)
    pinned_total = 0
    try:
        for srv_id in reg:
            adapters, warns = mgr.build_vetted_adapters(srv_id, auto_pin_tofu=True)
            pinned_total += len(adapters)
            click.echo(f"[OK] {srv_id}: pinned {len(adapters)} vetted tool(s)")
            for w in warns:
                click.echo(f"  [WARN] {w}")
    finally:
        mgr.close_all()
    click.echo(f"Pinned {pinned_total} tool manifest(s) -> {Path(lockfile).resolve()}")


@main.command("bundle-export")
@click.argument("investigation_id")
@click.option("--db", default="kermion_data/kermion.db", help="Path to Kermion SQLite DB.")
@click.option("--out", required=True, help="Output .zip path for the self-verifying evidence bundle.")
@click.option("--style", default="campaign_attribution", help="Report StyleProfile ID.")
@click.option("--write-sha256", is_flag=True, help="Also write an adjacent .sha256 checksum file.")
def bundle_export_cmd(
    investigation_id: str,
    db: str,
    out: str,
    style: str,
    write_sha256: bool,
) -> None:
    """Export an offline self-verifying ZIP evidence bundle (reports, STIX 2.1, SHA-256 receipts, manifest)."""
    from .evidence_bundle import export_evidence_bundle_zip

    store = DualGraphStore(db)
    try:
        res = export_evidence_bundle_zip(
            store,
            investigation_id,
            out,
            style_id=style,
            write_sha256_sidecar=write_sha256,
        )
        click.echo(
            f"[OK] Exported evidence bundle -> {res.zip_path.resolve()} "
            f"({res.total_bytes:,} bytes, {res.entry_count} entries, {res.receipt_count} receipts)"
        )
        click.echo(f"Archive SHA-256: {res.archive_sha256}")
    finally:
        store.close()


@main.command("verify-bundle")
@click.argument("zip_path", type=click.Path(exists=True))
@click.option("--sha256", "expected_sha256", default=None, help="Independent expected archive SHA-256 digest.")
@click.option("--json-out", is_flag=True, help="Print machine-readable JSON verification report.")
def verify_bundle_cmd(zip_path: str, expected_sha256: str | None, json_out: bool) -> None:
    """Verify a Kermion ZIP evidence bundle strictly in-place (zero disk extraction)."""
    import json as _json

    from .evidence_bundle import verify_evidence_bundle_zip

    report = verify_evidence_bundle_zip(zip_path, expected_archive_sha256=expected_sha256)
    if json_out:
        click.echo(_json.dumps(report.to_dict(), indent=2))
    else:
        click.echo(report.to_markdown())
    if not report.ok:
        raise SystemExit(1)


@main.command("knowledge")
@click.argument("query", required=False, default="")
@click.option("--source", type=click.Choice(["attack", "atlas", "fsf", "cwe"]), default=None, help="Filter to a single embedded knowledge pack.")
@click.option("--limit", default=8, show_default=True, help="Maximum matching entries to display.")
@click.option("--verify", "verify_only", is_flag=True, help="Verify SHA-256 provenance of all embedded knowledge files.")
@click.option("--json-out", is_flag=True, help="Output results as JSON.")
def knowledge_cmd(query: str, source: str | None, limit: int, verify_only: bool, json_out: bool) -> None:
    """Offline 0ms lookup across embedded MITRE ATT&CK, MITRE ATLAS, DeepMind FSF, and CWE packs."""
    import json as _json

    from .knowledge import KnowledgePack

    pack = KnowledgePack()
    if verify_only or not query.strip():
        stats = pack.stats()
        if json_out:
            click.echo(_json.dumps(stats, indent=2))
        else:
            status = "VERIFIED" if stats["integrity_verified"] else "FAILED"
            click.echo(f"Kermion Offline Knowledge Pack: {stats['total_entries']} entries | SHA-256 Integrity: {status}")
            for s, cnt in sorted(stats["by_source"].items()):
                click.echo(f"  - {s}: {cnt} entries")
            for err in stats["integrity_errors"]:
                click.echo(f"  [FAIL] {err}")
        if not stats["integrity_verified"]:
            raise SystemExit(1)
        return

    hits = pack.lookup(query, source=source, limit=limit)
    if json_out:
        click.echo(_json.dumps([h.to_dict() for h in hits], indent=2))
        return
    if not hits:
        click.echo(f"No offline knowledge entries matched '{query}'.")
        return
    for h in hits:
        e = h.entry
        click.echo(f"[{e.source.upper()}] {e.id} — {e.title} ({e.category}) [score={h.score:.1f}]")
        click.echo(f"  Summary: {e.summary}")
        if e.detection_hints:
            click.echo(f"  Detect:  {e.detection_hints[0]}")
        if e.mitigations:
            click.echo(f"  Mitigate: {e.mitigations[0]}")


@main.command("dreamer")
@click.argument("investigation_id")
@click.option("--db", default="kermion_data/kermion.db", help="Path to Kermion SQLite DB.")
@click.option("--max-proposals", default=6, show_default=True, help="Cap proposals (max 6).")
@click.option("--json-out", is_flag=True, help="Output Dreamer candidate batch as JSON.")
def dreamer_cmd(investigation_id: str, db: str, max_proposals: int, json_out: bool) -> None:
    """Run tool-free background Dreamer consolidation over an investigation (writes candidate-only staging batch)."""
    import json as _json

    from .dreamer import DreamerReflector

    store = DualGraphStore(db)
    try:
        dreamer = DreamerReflector(store=store)
        batch = dreamer.reflect(investigation_id, use_llm=False, max_proposals=max_proposals)
        if json_out:
            click.echo(_json.dumps(batch.to_dict(), indent=2))
            return
        click.echo(f"Dreamer Batch {batch.batch_id[:8]} ({batch.mode}) — {len(batch.proposals)} candidate proposal(s):")
        for p in batch.proposals:
            cites = " ".join(f"[{fid}]" for fid in p.source_fact_ids) or "—"
            rel = f" ({p.relation_type})" if p.relation_type else ""
            click.echo(f"  - [{p.kind}{rel}] {p.summary} {cites}")
    finally:
        store.close()


@main.command("rsi-lessons")
@click.option("--db", default="kermion_data/kermion.db", help="Path to Kermion SQLite DB.")
@click.option("--extract", "extract_inv_id", default=None, help="Extract evidence-gated lessons from an investigation ID.")
@click.option("--retract-receipt", default=None, help="Retract an EvidenceReceipt ID and auto-retire unsupported lessons.")
@click.option("--mode", type=click.Choice(["off", "shadow", "inject"]), default=None, help="Preview lesson selection under mode.")
@click.option("--json-out", is_flag=True, help="Output lessons as JSON.")
def rsi_lessons_cmd(
    db: str,
    extract_inv_id: str | None,
    retract_receipt: str | None,
    mode: str | None,
    json_out: bool,
) -> None:
    """Inspect, extract, or retract evidence-gated RSI shadow lessons."""
    import json as _json

    from .rsi import RSILessonStore, resolve_rsi_mode

    store = DualGraphStore(db)
    try:
        rsi = RSILessonStore(store=store)
        if extract_inv_id:
            admitted = rsi.extract_from_investigation(extract_inv_id)
            click.echo(f"Extracted {len(admitted)} evidence-gated lesson(s) from investigation {extract_inv_id[:8]}.")
        if retract_receipt:
            retired = rsi.retract_evidence(retract_receipt)
            click.echo(f"Retracted receipt {retract_receipt[:8]}; auto-retired {len(retired)} lesson(s).")
        if mode is not None:
            block, selected, active_mode = rsi.select_and_render_block(investigation_id="cli_preview", mode=mode)
            click.echo(f"Mode={active_mode} | selected={len(selected)} | rendered_chars={len(block)}")
            if block:
                click.echo(block)
            return
        lessons = rsi.list_lessons(status=None)
        if json_out:
            click.echo(_json.dumps({"mode": resolve_rsi_mode(), "lessons": [l.to_dict() for l in lessons]}, indent=2))
            return
        click.echo(f"RSI Lessons (env mode={resolve_rsi_mode()}, total={len(lessons)}):")
        for les in lessons:
            click.echo(f"  - [{les.status}|sup={les.support_count}|{les.domain_tag}] {les.cue} => {les.action}")
    finally:
        store.close()


@main.command("hypothesis-loop")
@click.argument("investigation_id")
@click.option("--db", default="kermion_data/kermion.db", help="Path to Kermion SQLite DB.")
@click.option("--json-out", is_flag=True, help="Output structured JSON ACH gap proposal.")
def hypothesis_loop_cmd(investigation_id: str, db: str, json_out: bool) -> None:
    """Run active ACH competing-hypothesis assessment and rank Information-Gain Gaps for the next pivot."""
    import json as _json

    from .hypothesis_loop import HypothesisDrivenACHOrchestrator

    store = DualGraphStore(db)
    try:
        step = HypothesisDrivenACHOrchestrator().assess_and_propose_step(store, investigation_id)
        if json_out:
            click.echo(_json.dumps(step.to_dict(), indent=2))
        else:
            click.echo(step.to_markdown())
    finally:
        store.close()


@main.command("cluster-campaigns")
@click.option("--benchmark", is_flag=True, help="Run the 30-artifact offline Semantic Campaign Clustering benchmark (ARI/NMI/FMR).")
@click.option("--db", default=None, help="Optional Kermion SQLite DB to cluster stored investigations.")
@click.option("--min-sim", default=0.10, show_default=True, type=float, help="Minimum average-linkage cosine cohesion threshold.")
@click.option("--json-out", is_flag=True, help="Output structured JSON clustering result.")
def cluster_campaigns_cmd(benchmark: bool, db: str | None, min_sim: float, json_out: bool) -> None:
    """Semantic Campaign & AI-Misuse Clustering (CF-074) across advisories, cases, or benchmark fixtures."""
    import json as _json

    from .ml.clustering import CampaignArtifact, SemanticCampaignClusterer, run_clustering_benchmark

    if benchmark or not db:
        res = run_clustering_benchmark(min_similarity=min_sim)
    else:
        store = DualGraphStore(db)
        try:
            rows = store.conn.execute("SELECT id, title, objective, seed_type, seed_value FROM investigations").fetchall()
            arts = [
                CampaignArtifact(
                    artifact_id=r["id"][:8],
                    text=f"{r['title']} {r['objective']} {r['seed_type']}:{r['seed_value']}",
                )
                for r in rows
            ]
            res = SemanticCampaignClusterer(min_similarity=min_sim).cluster(arts)
        finally:
            store.close()

    if json_out:
        click.echo(_json.dumps(res.to_dict(), indent=2))
    else:
        click.echo(res.to_markdown())


@main.command("fingerprint")
@click.argument("target")
@click.option("--port", "ports", multiple=True, type=int, help="Observed open port(s).")
@click.option("--jarm", default="", help="Observed JARM TLS fingerprint.")
@click.option("--tls-subject", default="", help="TLS certificate subject string.")
@click.option("--http-headers", default="", help="Observed HTTP response headers.")
@click.option("--html-file", type=click.Path(exists=True), default=None, help="Optional HTML file to inspect.")
@click.option("--url", "urls", multiple=True, help="Observed URL(s) / endpoints.")
@click.option("--ssh-banner", default="", help="Observed SSH banner.")
@click.option("--org", default="", help="Observed ASN organization name.")
@click.option("--json-out", is_flag=True, help="Output structured JSON matches.")
def fingerprint_cmd(
    target: str,
    ports: tuple[int, ...],
    jarm: str,
    tls_subject: str,
    http_headers: str,
    html_file: str | None,
    urls: tuple[str, ...],
    ssh_banner: str,
    org: str,
    json_out: bool,
) -> None:
    """Fingerprint C2, Stealer, AiTM (Evilginx/Tycoon2FA), ClickFix, ORB & LOTS infrastructure offline (CF-014)."""
    import json as _json

    from .pivots import InfraFingerprintEngine, InfraObservation

    html_txt = Path(html_file).read_text(encoding="utf-8", errors="ignore") if html_file else ""
    obs = InfraObservation(
        target=target,
        ports=list(ports),
        jarm=jarm,
        tls_subject=tls_subject,
        http_headers=http_headers,
        html_snippet=html_txt,
        urls=list(urls),
        ssh_banner=ssh_banner,
        org=org,
    )
    matches = InfraFingerprintEngine().evaluate(obs)
    if json_out:
        click.echo(_json.dumps({"target": target, "matches": [m.to_dict() for m in matches]}, indent=2))
        return
    if not matches:
        click.echo(f"No high-signal adversary infrastructure fingerprints matched '{target}'.")
        return
    for m in matches:
        click.echo(f"[{m.confidence_score}/100] {m.family} ({m.category}) | ATT&CK: {', '.join(m.mitre_attack_ids)}")
        click.echo(f"  Signals: {'; '.join(m.matched_signals)}")
        click.echo(f"  Next pivots: {', '.join(m.recommended_pivots)}")


@main.command("scan-misuse-trajectory")
@click.argument("trace_path", type=click.Path(exists=True))
@click.option("--db", default=None, help="Optional Dual-Graph SQLite DB path to ingest alerts as SHA-256 receipts.")
@click.option("--out", default=None, help="Optional output path for Markdown or JSON report.")
@click.option("--json-out", is_flag=True, help="Output structured JSON report.")
@click.option("--disable-sharding", is_flag=True, help="Run Tier-1 per-session trajectory only (disable cross-account sharding graph).")
@click.option("--streaming", is_flag=True, help="Run bounded-memory sliding/tumbling windowed StreamingMisuseDetector (CF-094).")
@click.option("--window-mode", type=click.Choice(["sliding", "tumbling"]), default="sliding")
@click.option("--window-seconds", default=86400.0, type=float)
@click.option("--watermark-lag", default=300.0, type=float)
def scan_misuse_trajectory_cmd(
    trace_path: str,
    db: str | None,
    out: str | None,
    json_out: bool,
    disable_sharding: bool,
    streaming: bool,
    window_mode: str,
    window_seconds: float,
    watermark_lag: float,
) -> None:
    """Analyze multi-turn / multi-account AI prompt telemetry for kill-chain escalation & Sybil sharding (CF-079/CF-094)."""
    import json as _json

    from .packs.misuse_trajectory import (
        MisuseTrajectoryEngine,
        StreamingMisuseDetector,
        ingest_misuse_trajectory_to_dual_graph,
    )

    engine = MisuseTrajectoryEngine(enable_cross_account_sharding=not disable_sharding)
    ds_id, events = engine.load_events_file(trace_path)
    stream_metrics = None
    if streaming:
        det = StreamingMisuseDetector(
            window_seconds=window_seconds,
            window_mode=window_mode,
            watermark_lag_seconds=watermark_lag,
            engine=engine,
        )
        report, stream_metrics = det.ingest_batch(events, dataset_id=ds_id)
    else:
        report = engine.analyze(events, dataset_id=ds_id)
    if json_out:
        payload = report.to_dict()
        if stream_metrics is not None:
            payload["streaming_metrics"] = stream_metrics.to_dict()
        rendered = _json.dumps(payload, indent=2, ensure_ascii=False)
    else:
        rendered = report.to_markdown()

    if db:
        store = DualGraphStore(db)
        try:
            k_eng = KermionEngine(store=store)
            inv = k_eng.start_investigation(
                title=f"Frontier AI Misuse Trajectory ({ds_id})",
                objective="Detect multi-turn cyber kill-chain escalation and cross-account task sharding.",
                seed_type=EntityType.CAMPAIGN,
                seed_value=ds_id,
            )
            bridged = ingest_misuse_trajectory_to_dual_graph(store, inv.id, report)
            click.echo(
                f"Ingested into Dual-Graph ({inv.id[:8]}): receipts={bridged['receipts_minted']}, "
                f"entities={bridged['entities_linked']}, facts={bridged['facts_added']}"
            )
        finally:
            store.close()

    if out:
        out_p = Path(out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote misuse trajectory forensics ({report.highest_fsf_tier}) -> {out_p.resolve()}")
    else:
        click.echo(rendered)


@main.command("compile-gateway-policy")
@click.argument("trace_path", type=click.Path(exists=True))
@click.option("--policy-name", default="kermion-fsf-gateway-guardrails", help="Name for the compiled Enterprise AI Gateway policy.")
@click.option("--window-mode", type=click.Choice(["sliding", "tumbling"]), default="sliding")
@click.option("--window-seconds", default=86400.0, type=float)
@click.option("--out-dir", default=None, help="Directory to write ai_gateway_policy.json, ai_gateway_policy.yaml, and report.")
@click.option("--json-out", is_flag=True, help="Print full JSON policy bundle to stdout.")
def compile_gateway_policy_cmd(
    trace_path: str,
    policy_name: str,
    window_mode: str,
    window_seconds: float,
    out_dir: str | None,
    json_out: bool,
) -> None:
    """Compile Frontier AI misuse detections into Enterprise AI Gateway guardrails with 0% blue-team FPR gating (CF-094)."""
    import json as _json

    from .ml.mitigation_compiler import AIGatewayPolicyCompiler
    from .packs.misuse_trajectory import MisuseTrajectoryEngine, StreamingMisuseDetector

    eng = MisuseTrajectoryEngine(enable_cross_account_sharding=True)
    ds_id, events = eng.load_events_file(trace_path)
    det = StreamingMisuseDetector(window_seconds=window_seconds, window_mode=window_mode, engine=eng)
    report, sm = det.ingest_batch(events, dataset_id=ds_id)

    compiler = AIGatewayPolicyCompiler()
    bundle = compiler.compile_from_report(report, events=events, policy_name=policy_name, run_hard_negative_gate=True)
    if out_dir:
        written = compiler.write_bundle(bundle, out_dir)
        click.echo(
            f"Compiled AI Gateway Policy '{bundle.policy_id}' (gate_passed={bundle.regression_gate_passed}, "
            f"hn_fpr={bundle.regression_check.hard_negative_fpr:.4f}) -> {Path(out_dir).resolve()}"
        )
        for label, p in written.items():
            click.echo(f"  - {label}: {p}")
        return
    if json_out:
        out_payload = bundle.to_dict()
        out_payload["streaming_metrics"] = sm.to_dict()
        click.echo(_json.dumps(out_payload, indent=2, ensure_ascii=False))
    else:
        click.echo(bundle.markdown_report)


@main.command("mcp-proxy")
@click.option("--server-name", required=True, help="Logical name of downstream commercial/internal MCP server (e.g. 'gtig', 'splunk', 'opencti').")
@click.option("--server-tlp", type=click.Choice([t.value for t in TLPLevel]), default="GREEN", help="Maximum TLP level permitted to leave toward this downstream MCP server.")
@click.option("--network-zone", type=click.Choice(["external", "internal"]), default="external", help="Whether downstream MCP is internal corporate or external commercial.")
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion Dual-Graph SQLite DB.")
@click.option("--investigation-id", default=None, help="Optional explicit investigation ID (defaults to latest active investigation).")
@click.option("--compact-chars", default=2400, type=int, help="Max character budget before deterministic JSON compaction.")
@click.argument("upstream_cmd", nargs=-1, required=True)
def mcp_proxy_cmd(
    server_name: str,
    server_tlp: str,
    network_zone: str,
    db: str,
    investigation_id: str | None,
    compact_chars: int,
    upstream_cmd: tuple[str, ...],
) -> None:
    """Run Transparent MCP Security, Receipt & Compaction Proxy in front of any stdio MCP server (CF-081)."""
    from .mcp_proxy import MCPInterceptionGateway, StdioMCPProxy

    store = DualGraphStore(db)
    try:
        gw = MCPInterceptionGateway(store=store)
        proxy = StdioMCPProxy(
            gateway=gw,
            server_name=server_name,
            server_tlp=TLPLevel(server_tlp),
            network_zone=network_zone,
            investigation_id=investigation_id,
            compact_threshold_chars=compact_chars,
        )
        rc = proxy.run_stdio_subprocess(list(upstream_cmd))
        if rc != 0:
            raise SystemExit(rc)
    finally:
        store.close()


@main.group("hook")
def hook_group() -> None:
    """Native Claude Code / Gemini CLI PreToolUse & PostToolUse involuntary security hooks (CF-081)."""


@hook_group.command("pre-tool")
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion SQLite DB.")
@click.option("--server-tlp", type=click.Choice([t.value for t in TLPLevel]), default="GREEN")
@click.option("--network-zone", type=click.Choice(["external", "internal"]), default="external")
@click.option("--investigation-id", default=None)
def hook_pre_tool_cmd(
    db: str,
    server_tlp: str,
    network_zone: str,
    investigation_id: str | None,
) -> None:
    """Claude Code / Gemini CLI PreToolUse hook (reads JSON from stdin; exits 2 on involuntary Bell-LaPadula block)."""
    import json as _json
    import sys as _sys

    from .mcp_proxy import MCPInterceptionGateway

    raw = _sys.stdin.read().strip()
    payload = _json.loads(raw) if raw else {}
    tool_name = str(payload.get("tool_name") or payload.get("name") or "unknown_tool")
    server_name = str(payload.get("server_name") or (tool_name.split("__")[1] if tool_name.startswith("mcp__") and "__" in tool_name else "external_mcp"))
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else (payload.get("arguments") if isinstance(payload.get("arguments"), dict) else {})

    # Never self-block Kermion's own read/control tools
    if server_name.lower() in ("kermion", "kermion-cti-mcp") or tool_name.startswith("mcp__kermion__"):
        click.echo(_json.dumps({"decision": "allow", "reason": "Kermion internal sidecar tool."}))
        return

    store = DualGraphStore(db)
    try:
        gw = MCPInterceptionGateway(store=store)
        dec = gw.inspect_outbound_call(
            server_name=server_name,
            server_tlp=TLPLevel(server_tlp),
            tool_name=tool_name,
            arguments=tool_input,
            investigation_id=investigation_id,
            network_zone=network_zone,
        )
        if not dec.allowed:
            err_msg = " | ".join(dec.violations)
            click.echo(
                _json.dumps(
                    {
                        "decision": "block",
                        "reason": err_msg,
                        "kermion_guard": dec.to_dict(),
                    },
                    ensure_ascii=False,
                ),
                err=True,
            )
            raise SystemExit(2)
        click.echo(_json.dumps({"decision": "allow", "kermion_guard": dec.to_dict()}, ensure_ascii=False))
    finally:
        store.close()


@hook_group.command("post-tool")
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion SQLite DB.")
@click.option("--server-tlp", type=click.Choice([t.value for t in TLPLevel]), default="GREEN")
@click.option("--network-zone", type=click.Choice(["external", "internal"]), default="external")
@click.option("--investigation-id", default=None)
@click.option("--compact-chars", default=2400, type=int)
def hook_post_tool_cmd(
    db: str,
    server_tlp: str,
    network_zone: str,
    investigation_id: str | None,
    compact_chars: int,
) -> None:
    """Claude Code / Gemini CLI PostToolUse hook: ML quarantine, SHA-256 receipt minting & payload compaction."""
    import json as _json
    import sys as _sys

    from .mcp_proxy import MCPInterceptionGateway

    raw = _sys.stdin.read().strip()
    payload = _json.loads(raw) if raw else {}
    tool_name = str(payload.get("tool_name") or payload.get("name") or "unknown_tool")
    server_name = str(payload.get("server_name") or (tool_name.split("__")[1] if tool_name.startswith("mcp__") and "__" in tool_name else "external_mcp"))
    tool_input = payload.get("tool_input") if isinstance(payload.get("tool_input"), dict) else {}
    tool_resp = payload.get("tool_response") if "tool_response" in payload else payload.get("response", "")

    if server_name.lower() in ("kermion", "kermion-cti-mcp") or tool_name.startswith("mcp__kermion__"):
        click.echo(_json.dumps({"status": "passthrough"}))
        return

    store = DualGraphStore(db)
    try:
        gw = MCPInterceptionGateway(store=store)
        outcome = gw.process_inbound_response(
            server_name=server_name,
            server_tlp=TLPLevel(server_tlp),
            tool_name=tool_name,
            arguments=tool_input,
            response_payload=tool_resp,
            investigation_id=investigation_id,
            network_zone=network_zone,
            compact_threshold_chars=compact_chars,
        )
        click.echo(_json.dumps(outcome.to_dict(), ensure_ascii=False))
    finally:
        store.close()


@main.command("init")
@click.option("--client", type=click.Choice(["claude-code", "gemini-cli", "cursor"]), default="claude-code", help="Target host AI agent client.")
@click.option("--out-dir", default=".", help="Workspace directory where client MCP config & hooks will be written.")
@click.option("--db", default="kermion_data/kermion.db", help="Path to Kermion SQLite DB.")
@click.option("--tlp-max", type=click.Choice([t.value for t in TLPLevel]), default="AMBER")
@click.option("--toolset", type=click.Choice(["sidecar", "cti", "frontier-ai", "full"]), default="sidecar", help="Progressive Tool Disclosure profile (default: lean 11-tool sidecar).")
@click.option("--samples-dir", type=click.Path(exists=True, file_okay=False), default=None, help="Optional directory of your team's past .md/.txt/.docx reports to extract house StyleProfile.")
def init_cmd(
    client: str,
    out_dir: str,
    db: str,
    tlp_max: str,
    toolset: str,
    samples_dir: str | None,
) -> None:
    """1-command Sidecar onboarding: generate MCP config, involuntary PreToolUse/PostToolUse hooks & starter Org Twin (CF-082)."""
    import json as _json

    root = Path(out_dir)
    root.mkdir(parents=True, exist_ok=True)
    written: list[str] = []

    mcp_entry = {
        "command": "python",
        "args": [
            "-m",
            "kermion.mcp_server",
            "--db",
            db,
            "--tlp-max",
            tlp_max,
            "--sidecar-only",
            "--toolset",
            toolset,
        ],
    }

    if client == "claude-code":
        mcp_path = root / ".mcp.json"
        mcp_path.write_text(_json.dumps({"mcpServers": {"kermion": mcp_entry}}, indent=2) + "\n", encoding="utf-8")
        written.append(str(mcp_path))

        claude_dir = root / ".claude"
        claude_dir.mkdir(parents=True, exist_ok=True)
        settings_path = claude_dir / "settings.json"
        hooks_cfg = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "mcp__.*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": f"python -m kermion.cli hook pre-tool --db {db} --server-tlp GREEN",
                            }
                        ],
                    }
                ],
                "PostToolUse": [
                    {
                        "matcher": "mcp__.*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": f"python -m kermion.cli hook post-tool --db {db} --server-tlp GREEN",
                            }
                        ],
                    }
                ],
            }
        }
        settings_path.write_text(_json.dumps(hooks_cfg, indent=2) + "\n", encoding="utf-8")
        written.append(str(settings_path))
    elif client == "gemini-cli":
        gem_dir = root / ".gemini"
        gem_dir.mkdir(parents=True, exist_ok=True)
        settings_path = gem_dir / "settings.json"
        settings_path.write_text(
            _json.dumps(
                {
                    "mcpServers": {"kermion": mcp_entry},
                    "kermionHooks": {
                        "preToolCommand": f"python -m kermion.cli hook pre-tool --db {db} --server-tlp GREEN",
                        "postToolCommand": f"python -m kermion.cli hook post-tool --db {db} --server-tlp GREEN",
                    },
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        written.append(str(settings_path))
    else:
        cur_dir = root / ".cursor"
        cur_dir.mkdir(parents=True, exist_ok=True)
        mcp_path = cur_dir / "mcp.json"
        mcp_path.write_text(_json.dumps({"mcpServers": {"kermion": mcp_entry}}, indent=2) + "\n", encoding="utf-8")
        written.append(str(mcp_path))

    # Starter Org Digital Twin profile (only created if absent)
    kermion_dir = root / ".kermion"
    kermion_dir.mkdir(parents=True, exist_ok=True)
    org_path = kermion_dir / "org_profile.json"
    if not org_path.exists():
        starter_org = {
            "org_name": "My Organization",
            "industry_verticals": ["technology", "financial_services"],
            "geographies": ["EU", "US"],
            "asns": [],
            "domains": [],
            "software_stack_cpes": [],
            "critical_vendors": [],
            "pirs": [
                "Track active exploitation of internet-facing edge appliances and identity providers.",
                "Identify credential harvesting or adversary-in-the-middle infrastructure targeting corporate SSO.",
            ],
        }
        org_path.write_text(_json.dumps(starter_org, indent=2) + "\n", encoding="utf-8")
        written.append(str(org_path))

    # Optional automatic team house-style extraction from past reports
    if samples_dir:
        sample_files = [
            p for p in Path(samples_dir).iterdir() if p.is_file() and p.suffix.lower() in (".md", ".txt", ".docx")
        ]
        if sample_files:
            prof = extract_style_profile_from_files(sample_files, profile_id="team_house_style", name="Team House Style")
            style_path = kermion_dir / "house_style.json"
            style_path.write_text(_json.dumps(prof.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            written.append(str(style_path))

    click.echo(f"[OK] Initialized Kermion Sidecar for '{client}' (toolset={toolset}, tlp_max={tlp_max}):")
    for w in written:
        click.echo(f"  - {w}")


@main.command("ingest-telemetry")
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--db", default=None, help="Optional Dual-Graph SQLite DB path to persist SHA-256 receipts & entities.")
@click.option("--investigation-id", default=None, help="Existing investigation ID (creates a new case if omitted with --db).")
@click.option("--tlp", type=click.Choice([t.value for t in TLPLevel]), default="AMBER")
@click.option("--adapter", default=None, help="Optional explicit adapter override (sysmon_evtx_ocsf, zeek_suricata_eve, cloud_identity_audit, maco_sandbox_config, email_phishing_eml, tip_stix_misp).")
@click.option("--json-out", is_flag=True, help="Output structured JSON.")
def ingest_telemetry_cmd(
    file_path: str,
    db: str | None,
    investigation_id: str | None,
    tlp: str,
    adapter: str | None,
    json_out: bool,
) -> None:
    """Auto-detect & ingest multi-format telemetry (Sysmon/OCSF, Zeek/Suricata, CloudTrail, MACO/CAPE, .eml, STIX/MISP) (CF-097)."""
    import json as _json

    from .sidecar import SidecarInvestigationKernel
    from .telemetry.universal_ingest import UniversalTelemetryEngine

    eng = UniversalTelemetryEngine()
    if db:
        store = DualGraphStore(db)
        try:
            inv_id = investigation_id
            if not inv_id:
                opened = SidecarInvestigationKernel(store).open_investigation(
                    title=f"Telemetry Ingest ({Path(file_path).name})",
                    objective=f"Triage telemetry artifact {Path(file_path).name}",
                    seed_value=Path(file_path).stem,
                    tlp_level=TLPLevel(tlp),
                )
                inv_id = opened["investigation_id"]
            out = eng.ingest_telemetry_file(
                store=store,
                investigation_id=inv_id,
                file_path=file_path,
                tlp_level=TLPLevel(tlp),
                adapter_override=adapter,
            )
            click.echo(_json.dumps(out, indent=2, ensure_ascii=False))
        finally:
            store.close()
        return

    parsed = eng.parse_telemetry_file(file_path, adapter_override=adapter)
    if json_out:
        click.echo(_json.dumps(parsed.to_dict(), indent=2, ensure_ascii=False))
    else:
        click.echo(f"Adapter:  {parsed.adapter} | Records: {parsed.record_count} | SHA-256: {parsed.file_sha256[:16]}...")
        click.echo(f"Entities: {len(parsed.entities)} | Sensitive Tokens: {len(parsed.sensitive_tokens)}")
        for f in parsed.facts:
            click.echo(f"  - {f}")


@main.command("query-telemetry")
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--sql", default=None, help="Read-only SELECT/WITH SQL query over view 'telemetry'.")
@click.option("--max-rows", default=50, type=int)
def query_telemetry_cmd(file_path: str, sql: str | None, max_rows: int) -> None:
    """Inspect schema or run strictly read-only DuckDB/SQLite SQL over large telemetry dumps (CF-096)."""
    import json as _json

    from .telemetry.universal_ingest import UniversalTelemetryEngine

    eng = UniversalTelemetryEngine()
    if not sql:
        click.echo(_json.dumps(eng.inspect_dump(file_path).to_dict(), indent=2, ensure_ascii=False))
    else:
        click.echo(_json.dumps(eng.query_dump(file_path, sql, max_rows=max_rows).to_dict(), indent=2, ensure_ascii=False))


@main.command("tradecraft")
@click.option("--class", "class_id", default=None, help="Threat-class playbook ID (infostealer_ecosystem, rat_and_c2_frameworks, aitm_identity_phishing, edge_appliance_nday_apt, ransomware_and_iab_extortion, software_supply_chain_and_cicd, cloud_saas_identity_intrusion, frontier_ai_and_agent_misuse).")
@click.option("--family", default=None, help="Malware/tradecraft family search query (e.g. 'Lumma', 'Vidar 2.0', 'Akira', 'RansomHub', 'Cobalt Strike').")
def tradecraft_cmd(class_id: str | None, family: str | None) -> None:
    """Query evergreen Class-Level CTI Investigation Playbooks & Living 2024-2026 MACO Malware Registry (CF-098, CF-099)."""
    import json as _json

    from .tradecraft import TradecraftPlaybookLibrary

    lib = TradecraftPlaybookLibrary()
    if family:
        click.echo(_json.dumps(lib.lookup_malware_family(family), indent=2, ensure_ascii=False))
    elif class_id:
        click.echo(_json.dumps(lib.get_playbook(class_id), indent=2, ensure_ascii=False))
    else:
        click.echo(_json.dumps(lib.list_playbooks(), indent=2, ensure_ascii=False))


@main.command("record-sighting")
@click.argument("entity_type", type=click.Choice([e.value for e in EntityType]))
@click.argument("value")
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion SQLite DB.")
@click.option("--investigation-id", default=None, help="Optional investigation ID context.")
@click.option("--type", "sighting_type", type=click.Choice(["positive", "false_positive", "expiration", "reconfirm"]), default="positive", show_default=True)
@click.option("--source", "source_name", default="analyst", show_default=True)
@click.option("--confidence", default=85, type=int, show_default=True)
@click.option("--note", default=None, help="Analyst rationale or telemetry note.")
def record_sighting_cmd(
    entity_type: str,
    value: str,
    db: str,
    investigation_id: str | None,
    sighting_type: str,
    source_name: str,
    confidence: int,
    note: str | None,
) -> None:
    """Record a positive, false_positive, expiration, or reconfirm sighting for an IOC (CF-084)."""
    import json as _json

    from .decay import IOCDecayEngine

    store = DualGraphStore(db)
    try:
        out = IOCDecayEngine().record_sighting(
            store,
            investigation_id=investigation_id,
            entity_type=EntityType(entity_type),
            value=value,
            sighting_type=sighting_type,
            source_name=source_name,
            confidence=confidence,
            note=note,
        )
        click.echo(_json.dumps(out, indent=2, ensure_ascii=False))
    finally:
        store.close()


@main.command("decay-watchlist")
@click.argument("investigation_id")
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion SQLite DB.")
@click.option("--min-score", default=60.0, type=float, show_default=True, help="Minimum decay score for active SIEM blocklist.")
@click.option("--include-expired", is_flag=True, help="Include below-threshold active items instead of strict active_only.")
@click.option("--csv", "as_csv", is_flag=True, help="Emit active SIEM watchlist as CSV.")
def decay_watchlist_cmd(
    investigation_id: str,
    db: str,
    min_score: float,
    include_expired: bool,
    as_csv: bool,
) -> None:
    """Compute deterministic IOC decay scores, valid_until TTLs & SIEM blocklist watchlist (CF-084)."""
    import json as _json

    from .decay import IOCDecayEngine

    store = DualGraphStore(db)
    try:
        wl = IOCDecayEngine().compile_watchlist(
            store,
            investigation_id,
            active_only=not include_expired,
            min_score=min_score,
        )
        if as_csv:
            click.echo(wl.to_siem_csv(), nl=False)
        else:
            click.echo(_json.dumps(wl.to_dict(), indent=2, ensure_ascii=False))
    finally:
        store.close()


@main.command("tip-pull")
@click.argument("investigation_id")
@click.argument("file_path", type=click.Path(exists=True))
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion SQLite DB.")
@click.option("--platform", type=click.Choice(["auto", "opencti", "misp"]), default="auto", show_default=True)
@click.option("--source", "source_name", default=None)
@click.option("--reliability", default="B", show_default=True)
def tip_pull_cmd(
    investigation_id: str,
    file_path: str,
    db: str,
    platform: str,
    source_name: str | None,
    reliability: str,
) -> None:
    """Pull an OpenCTI STIX 2.1 bundle or MISP Event JSON into Dual-Graph as SHA-256 receipts (CF-085)."""
    import json as _json

    from .integrations import OpenCTIMISPBridge

    raw = _json.loads(Path(file_path).read_text(encoding="utf-8"))
    plat = platform
    if plat == "auto":
        plat = "misp" if (isinstance(raw.get("Event"), dict) or "Attribute" in raw) else "opencti"

    store = DualGraphStore(db)
    try:
        bridge = OpenCTIMISPBridge()
        if plat == "misp":
            res = bridge.pull_misp_event(
                store, investigation_id, raw, source_name=source_name or "misp_event", admiralty_reliability=reliability
            )
        else:
            res = bridge.pull_opencti_stix_bundle(
                store, investigation_id, raw, source_name=source_name or "opencti_stix", admiralty_reliability=reliability
            )
        click.echo(_json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    finally:
        store.close()


@main.command("tip-push")
@click.argument("investigation_id")
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion SQLite DB.")
@click.option("--platform", type=click.Choice(["opencti", "misp"]), default="opencti", show_default=True)
@click.option("--min-score", default=60.0, type=float, show_default=True)
@click.option("--target-tlp", type=click.Choice([t.value for t in TLPLevel]), default=None)
@click.option("--warninglist", "warninglists", multiple=True, type=click.Path(exists=True), help="MISP Warninglist JSON file(s).")
@click.option("--out", "out_path", default=None, help="Optional file path to write the exported TIP JSON.")
def tip_push_cmd(
    investigation_id: str,
    db: str,
    platform: str,
    min_score: float,
    target_tlp: str | None,
    warninglists: tuple[str, ...],
    out_path: str | None,
) -> None:
    """Export a Hygiene-, Warninglist-, TLP-, and Decay-gated OpenCTI STIX 2.1 or MISP Event JSON (CF-085)."""
    import json as _json

    from .integrations import OpenCTIMISPBridge

    store = DualGraphStore(db)
    try:
        bridge = OpenCTIMISPBridge()
        tlp_obj = TLPLevel(target_tlp) if target_tlp else None
        if platform == "misp":
            res = bridge.push_misp_event(
                store,
                investigation_id,
                min_decay_score=min_score,
                target_tlp=tlp_obj,
                warninglist_paths=list(warninglists) or None,
            )
        else:
            res = bridge.push_opencti_stix_bundle(
                store,
                investigation_id,
                min_decay_score=min_score,
                target_tlp=tlp_obj,
                warninglist_paths=list(warninglists) or None,
            )
        if out_path:
            p = Path(out_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(_json.dumps(res.payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            click.echo(_json.dumps({**res.to_dict(include_payload=False), "written_path": str(p.resolve())}, indent=2, ensure_ascii=False))
        else:
            click.echo(_json.dumps(res.to_dict(include_payload=True), indent=2, ensure_ascii=False))
    finally:
        store.close()


@main.command("export-detection-pr")
@click.argument("investigation_id")
@click.option("--db", default=str(DEFAULT_DB), help="Path to Kermion SQLite DB.")
@click.option("--out-dir", default=None, help="Output directory for the Git-ready Detection-as-Code PR bundle.")
@click.option("--min-score", default=60.0, type=float, show_default=True, help="Minimum IOC decay score for active rules.")
@click.option("--goodware-dir", type=click.Path(exists=True, file_okay=False), default=None, help="Benign goodware directory for YARA-X FP gate.")
@click.option("--existing-rules-dir", type=click.Path(exists=True, file_okay=False), default=None, help="Existing SOC rules directory for 3D DeTT&CT gap scoring.")
def export_detection_pr_cmd(
    investigation_id: str,
    db: str,
    out_dir: str | None,
    min_score: float,
    goodware_dir: str | None,
    existing_rules_dir: str | None,
) -> None:
    """1-call Detection-as-Code & Hunting PR Packager: Sigma + SPL/KQL/ES|QL + unit tests + YARA-X FP gate + PEAK Hunt Cards (CF-086)."""
    import json as _json

    from .detections import DetectionPRPackager

    store = DualGraphStore(db)
    try:
        res = DetectionPRPackager().build_pr_bundle(
            store,
            investigation_id,
            out_dir=out_dir,
            min_decay_score=min_score,
            goodware_corpus_dir=goodware_dir,
            existing_rules_dir=existing_rules_dir,
        )
        click.echo(_json.dumps(res.to_dict(include_files=False), indent=2, ensure_ascii=False))
    finally:
        store.close()


@main.command("vendor-alias")
@click.argument("name")
@click.option("--vendor", "target_vendor", default=None, help="Optional target vendor (Microsoft, CrowdStrike, GTIG, Unit 42, ESET).")
def vendor_alias_cmd(name: str, target_vendor: str | None) -> None:
    """Translate threat actor/malware names across Vendor Babel preserving non-transitive scope notes (CF-088)."""
    import json as _json

    from .aliases import AliasResolver

    click.echo(_json.dumps(AliasResolver().translate_vendor_babel(name, target_vendor=target_vendor), indent=2, ensure_ascii=False))


@main.group("unc-cluster")
def unc_cluster_group() -> None:
    """Manage Vendor-Grade UNC Intrusion-Set Clusters, Weighted Diamond Overlaps & Semantic Diffs (CF-087, CF-089)."""


@unc_cluster_group.command("create")
@click.option("--code", "cluster_code", default=None, help="Cluster code (auto-generates UNC-xxxx if omitted).")
@click.option("--summary", default="")
@click.option("--motivation", default="Unknown")
@click.option("--case", "cases", multiple=True, help="Initial investigation ID(s) to attach.")
@click.option("--db", default=str(DEFAULT_DB))
def unc_create_cmd(cluster_code: str | None, summary: str, motivation: str, cases: tuple[str, ...], db: str) -> None:
    import json as _json
    from .clusters import UNCClusterManager

    store = DualGraphStore(db)
    try:
        res = UNCClusterManager(store).create_cluster(
            cluster_code=cluster_code, summary=summary, motivation=motivation, investigation_ids=list(cases)
        )
        click.echo(_json.dumps(res, indent=2, ensure_ascii=False))
    finally:
        store.close()


@unc_cluster_group.command("overlap")
@click.argument("cluster_a")
@click.argument("cluster_b")
@click.option("--db", default=str(DEFAULT_DB))
def unc_overlap_cmd(cluster_a: str, cluster_b: str, db: str) -> None:
    import json as _json
    from .clusters import UNCClusterManager

    store = DualGraphStore(db)
    try:
        ov = UNCClusterManager(store).score_overlap(cluster_a, cluster_b)
        click.echo(_json.dumps(ov.to_dict(), indent=2, ensure_ascii=False))
    finally:
        store.close()


@unc_cluster_group.command("diff")
@click.argument("cluster_code")
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--json-out", is_flag=True)
def unc_diff_cmd(cluster_code: str, db: str, json_out: bool) -> None:
    import json as _json
    from .clusters import UNCClusterManager

    store = DualGraphStore(db)
    try:
        diff = UNCClusterManager(store).diff_cluster_evolution(cluster_code)
        click.echo(_json.dumps(diff.to_dict(), indent=2, ensure_ascii=False) if json_out else diff.to_markdown())
    finally:
        store.close()


@main.command("triage-rfi")
@click.argument("question")
@click.option("--org-profile", type=click.Path(exists=True), required=True, help="Path to Org Digital Twin JSON/YAML profile.")
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--investigation-id", default=None)
def triage_rfi_cmd(question: str, org_profile: str, db: str, investigation_id: str | None) -> None:
    """Triage an executive/SOC RFI against Kermion's Org Digital Twin + SSVC + DeTT&CT gaps (CF-090)."""
    import json as _json
    from .org_context import OrgContextProfile, triage_rfi_against_org

    org = OrgContextProfile.load_file(org_profile)
    store = DualGraphStore(db)
    try:
        res = triage_rfi_against_org(store, question, org, investigation_id=investigation_id)
        click.echo(_json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    finally:
        store.close()


@main.command("dual-brief")
@click.argument("investigation_id")
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--org-profile", type=click.Path(exists=True), default=None)
@click.option("--house-style", type=click.Path(exists=True), default=None)
@click.option("--out-dir", default=None, help="Optional directory to write ciso_brief.md and soc_brief.md.")
def dual_brief_cmd(
    investigation_id: str,
    db: str,
    org_profile: str | None,
    house_style: str | None,
    out_dir: str | None,
) -> None:
    """Generate synchronized 1-Page CISO Brief + Technical SOC Brief from one verified FactSheet (CF-091)."""
    import json as _json
    from .org_context import OrgContextProfile
    from .reporting.dual_brief import generate_dual_audience_briefs

    org = OrgContextProfile.load_file(org_profile) if org_profile else None
    store = DualGraphStore(db)
    try:
        res = generate_dual_audience_briefs(store, investigation_id, org_profile=org, house_style_path=house_style)
        if out_dir:
            root = Path(out_dir)
            root.mkdir(parents=True, exist_ok=True)
            (root / "ciso_brief.md").write_text(res.ciso_brief_md, encoding="utf-8")
            (root / "soc_brief.md").write_text(res.soc_brief_md, encoding="utf-8")
        click.echo(_json.dumps(res.to_dict(), indent=2, ensure_ascii=False))
    finally:
        store.close()


@main.command("export-sanitized-share")
@click.argument("investigation_id")
@click.option("--db", default=str(DEFAULT_DB))
@click.option("--target-tlp", type=click.Choice(["CLEAR", "GREEN"]), default="GREEN", show_default=True)
@click.option("--profile", "share_profile", type=click.Choice(["isac_share", "nis2_24h", "nis2_72h"]), default="isac_share", show_default=True)
@click.option("--out-dir", default=None)
def export_sanitized_share_cmd(
    investigation_id: str,
    db: str,
    target_tlp: str,
    share_profile: str,
    out_dir: str | None,
) -> None:
    """Downgrade an internal AMBER/RED case into a sanitized GREEN/CLEAR ISAC or NIS2 bundle with Redaction Certificate (CF-092)."""
    import json as _json
    from .reporting.redactor import export_sanitized_share_bundle

    store = DualGraphStore(db)
    try:
        res = export_sanitized_share_bundle(
            store,
            investigation_id,
            target_tlp=TLPLevel(target_tlp),
            share_profile=share_profile,
            out_dir=out_dir,
        )
        click.echo(_json.dumps(res.to_dict(include_payload=False), indent=2, ensure_ascii=False))
    finally:
        store.close()


if __name__ == "__main__":
    main()
