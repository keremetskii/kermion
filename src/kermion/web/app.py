"""Kermion Local Web Console & Control Plane API (ARTEX-style UX, strictly 127.0.0.1 + Setup Token).

Security defaults learned directly from ARTEX public exposures:
- Binds strictly to `127.0.0.1` by default (never `0.0.0.0` unless explicitly overridden).
- Generates a cryptographically random one-time Setup Token on boot (`X-Kermion-Token`) so
  unauthenticated cross-origin / local scripts cannot invoke investigations or read intel.
- Zero external CDN dependencies in the UI — works 100% air-gapped for TLP:RED cases!
"""

from __future__ import annotations

from functools import wraps
import ipaddress
from pathlib import Path
import re
import secrets
from typing import Any

from flask import Flask, jsonify, render_template, request

from ..connectors.tier1_osint import build_all_configured_connectors
from ..detections.validator import validate_sigma_rule, validate_yara_rule
from ..engine import KermionEngine
from ..env import load_dotenv_if_present
from ..exporters import (
    export_attack_navigator_layer,
    export_detection_scaffolds,
    export_stix21_bundle,
)
from ..frameworks import FrameworkAnalyzer
from ..hygiene import PivotHygieneEngine
from ..llm import LLMRouter, LLMRouterConfig
from ..models import EntityType, PAPMode, TLPLevel
from ..org_context import evaluate_ssvc
from ..packs.ai_threat_intel import build_frontier_ai_threat_pack
from ..packs.counter_ai import analyze_telemetry_for_agentic_attack, build_counter_ai_pack
from ..policy import SecurityPolicyEngine
from ..reporting import (
    BUILTIN_STYLE_PROFILES,
    MicroSlotReportGenerator,
    StyleProfile,
    compile_factsheet_from_store,
    extract_style_profile_from_texts,
    get_builtin_profile,
)
from ..storage import DualGraphStore
from ..vti.poc_vetter import FakePoCScanner
from ..watchtower import WatchtowerEngine


def _detect_seed_type(value: str) -> EntityType:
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


def create_app(
    db_path: str | Path = "kermion_data/kermion.db",
    setup_token: str | None = None,
    enable_live_connectors: bool = False,
    llm_model: str | None = None,
) -> Flask:
    load_dotenv_if_present()
    app = Flask(__name__, template_folder="templates")
    token = setup_token or secrets.token_urlsafe(24)
    app.config["KERMION_TOKEN"] = token
    app.config["KERMION_DB"] = str(db_path)

    store = DualGraphStore(db_path)
    connectors = build_all_configured_connectors() if enable_live_connectors else []
    llm_router: LLMRouter | None = None
    if llm_model:
        cfg = LLMRouterConfig.from_env()
        cfg.planner_model = llm_model
        cfg.fast_model = llm_model
        cfg.ach_model = llm_model
        llm_router = LLMRouter(config=cfg)
    policy = SecurityPolicyEngine(use_ml_cascade=True, stage2_router=llm_router)
    engine = KermionEngine(store=store, connectors=connectors, policy=policy)
    hygiene = PivotHygieneEngine()
    frameworks = FrameworkAnalyzer()
    for pack in (build_counter_ai_pack(), build_frontier_ai_threat_pack()):
        for fw in pack.frameworks:
            frameworks.register(fw)
    report_gen = MicroSlotReportGenerator()
    poc_scanner = FakePoCScanner()
    watchtower = WatchtowerEngine()
    custom_profiles: dict[str, StyleProfile] = {}

    app.extensions["kermion_store"] = store
    app.extensions["kermion_engine"] = engine

    @app.after_request
    def _security_headers(resp):
        resp.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
        )
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        resp.headers.setdefault("Referrer-Policy", "no-referrer")
        return resp

    def require_token(fn):
        @wraps(fn)
        def _wrapped(*args, **kwargs):
            supplied = request.headers.get("X-Kermion-Token") or request.args.get("token") or ""
            if not secrets.compare_digest(supplied, token):
                return jsonify({"error": "Unauthorized. Provide valid X-Kermion-Token."}), 401
            return fn(*args, **kwargs)

        return _wrapped

    @app.get("/")
    def index() -> str:
        return render_template("console.html")

    @app.get("/api/health")
    def health():
        ok, count, msg = store.verify_audit_chain()
        return jsonify(
            {
                "status": "ok",
                "audit_chain_verified": ok,
                "audit_entries": count,
                "audit_message": msg,
                "built_in_profiles": sorted(BUILTIN_STYLE_PROFILES.keys()),
                "built_in_frameworks": sorted(frameworks.registry.keys()),
            }
        )

    @app.get("/api/investigations")
    @require_token
    def list_investigations():
        rows = store.conn.execute(
            "SELECT id, title, objective, seed_type, seed_value, tlp_level, pap_mode, status, intents_executed, max_intents, created_at "
            "FROM investigations ORDER BY created_at DESC"
        ).fetchall()
        return jsonify({"investigations": [dict(r) for r in rows]})

    @app.post("/api/investigations")
    @require_token
    def create_investigation():
        body = request.get_json(force=True) or {}
        seed = str(body.get("seed", "")).strip()
        raw_text = str(body.get("raw_text", "")).strip()
        if not seed and not raw_text:
            return jsonify({"error": "Provide 'seed' or 'raw_text'."}), 400

        try:
            tlp = TLPLevel(str(body.get("tlp", "CLEAR")))
        except ValueError:
            return jsonify({"error": f"Invalid TLP level. Allowed: {[t.value for t in TLPLevel]}"}), 400
        try:
            max_hops = max(0, min(5, int(body.get("max_hops", 2))))
            max_intents = max(1, min(100, int(body.get("max_intents", 20))))
        except (TypeError, ValueError):
            return jsonify({"error": "'max_hops' and 'max_intents' must be valid integers."}), 400

        title = str(body.get("title") or (f"Investigation {seed}" if seed else "Offline Report Triage"))
        objective = str(body.get("objective") or "Map verified infrastructure, verify claims, and emit detections.")
        seed_type = _detect_seed_type(seed) if seed else EntityType.CAMPAIGN
        seed_val = seed or title

        inv = engine.start_investigation(
            title=title,
            objective=objective,
            seed_type=seed_type,
            seed_value=seed_val,
            tlp_level=tlp,
            pap_mode=PAPMode.PASSIVE_ONLY,
            max_hops=max_hops,
            max_intents=max_intents,
        )
        ingested = 0
        if raw_text:
            ingested = engine.ingest_local_text(inv.id, raw_text, source_label="web_console_input")

        summary = engine.run_autonomous_loop(inv.id)
        return jsonify(
            {
                "investigation_id": inv.id,
                "status": summary.investigation.status,
                "entities_count": summary.entities_count,
                "receipts_count": summary.receipts_count,
                "hygiene_interventions": summary.hygiene_interventions,
                "ingested_observables": ingested,
                "silent_overlaps": [
                    {"entity": f"{o.entity.entity_type.value}:{o.entity.canonical_value}", "cases": o.overlapping_titles}
                    for o in summary.silent_overlaps
                ],
            }
        ), 201

    @app.get("/api/investigations/<inv_id>/graph")
    @require_token
    def get_dual_graph(inv_id: str):
        inv = store.get_investigation(inv_id)
        if not inv:
            return jsonify({"error": "Investigation not found."}), 404
        entities = store.get_investigation_entities(inv.id)
        rels = store.get_investigation_relationships(inv.id)
        exp_nodes = store.get_exploration_nodes(inv.id)
        receipts = store.get_investigation_receipts(inv.id)
        overlaps = store.find_silent_overlaps(inv.id)

        return jsonify(
            {
                "investigation": {
                    "id": inv.id,
                    "title": inv.title,
                    "objective": inv.objective,
                    "tlp": inv.tlp_level.value,
                    "pap": inv.pap_mode.value,
                    "status": inv.status,
                    "intents_executed": inv.intents_executed,
                    "max_intents": inv.max_intents,
                },
                "reality_graph": {
                    "nodes": [
                        {
                            "id": e.id,
                            "type": e.entity_type.value,
                            "label": e.canonical_value,
                            "hygiene_status": e.hygiene_status.value,
                            "hygiene_reason": e.hygiene_reason,
                            "pivot_quality_score": e.pivot_quality_score,
                            "attributes": e.attributes,
                        }
                        for e in entities
                    ],
                    "edges": [
                        {
                            "id": r.id,
                            "source": r.source_entity_id,
                            "target": r.target_entity_id,
                            "rel_type": r.rel_type.value,
                            "admiralty": r.admiralty_grade,
                            "receipt_id": r.evidence_receipt_id,
                        }
                        for r in rels
                    ],
                },
                "exploration_graph": {
                    "nodes": [
                        {
                            "id": n.id,
                            "type": n.node_type.value,
                            "title": n.title,
                            "status": n.status.value,
                            "hop_depth": n.hop_depth,
                            "admiralty": n.admiralty_grade,
                            "receipt_id": n.evidence_receipt_id,
                            "content": n.content,
                        }
                        for n in exp_nodes
                    ]
                },
                "receipts": [
                    {
                        "id": r.id,
                        "source_name": r.source_name,
                        "reliability": r.source_reliability,
                        "root_origin_id": r.root_origin_id,
                        "sha256": r.content_sha256,
                        "tainted": r.tainted_untrusted,
                        "prompt_injection_hit": r.prompt_injection_hit,
                        "collected_at": r.collected_at,
                    }
                    for r in receipts
                ],
                "silent_overlaps": [
                    {"entity": f"{o.entity.entity_type.value}:{o.entity.canonical_value}", "cases": o.overlapping_titles}
                    for o in overlaps
                ],
            }
        )

    @app.post("/api/investigations/<inv_id>/hint")
    @require_token
    def post_hint(inv_id: str):
        body = request.get_json(force=True) or {}
        hint = str(body.get("hint", "")).strip()
        if not hint:
            return jsonify({"error": "Hint text required."}), 400
        node_id = engine.inject_hint(inv_id, hint)
        return jsonify({"node_id": node_id, "hint": hint})

    @app.post("/api/investigations/<inv_id>/pause")
    @require_token
    def pause_inv(inv_id: str):
        engine.pause(inv_id)
        return jsonify({"status": "paused"})

    @app.post("/api/investigations/<inv_id>/resume")
    @require_token
    def resume_inv(inv_id: str):
        engine.resume(inv_id)
        return jsonify({"status": "running"})

    @app.post("/api/investigations/<inv_id>/report")
    @require_token
    def build_report(inv_id: str):
        body = request.get_json(silent=True) or {}
        style_id = str(body.get("style_id", "campaign_attribution"))
        fw_id = body.get("framework_id")

        profile = custom_profiles.get(style_id) or get_builtin_profile(style_id)
        overlaps = store.find_silent_overlaps(inv_id)
        fs = compile_factsheet_from_store(store, inv_id, overlaps=overlaps)
        inv = store.get_investigation(inv_id)
        llm_cb = llm_router.make_report_callback(inv.tlp_level if inv else TLPLevel.CLEAR) if llm_router else None
        rep = report_gen.generate(fs, profile, llm_callback=llm_cb)
        md = rep.markdown
        if fw_id and fw_id in frameworks.registry:
            fw_res = frameworks.evaluate(store, inv_id, str(fw_id))
            md = md.rstrip() + "\n\n---\n\n" + fw_res.to_markdown()

        return jsonify(
            {
                "profile_id": rep.profile_id,
                "quality_score": rep.overall_quality_score,
                "lint_passed": rep.overall_lint_passed,
                "markdown": md,
            }
        )

    @app.get("/api/investigations/<inv_id>/export/<fmt>")
    @require_token
    def export_artifact(inv_id: str, fmt: str):
        if fmt == "stix":
            return jsonify({"format": "stix21", "content": export_stix21_bundle(store, inv_id)})
        if fmt == "navigator":
            return jsonify({"format": "attack_navigator", "content": export_attack_navigator_layer(store, inv_id)})
        if fmt == "detections":
            scaffolds = export_detection_scaffolds(store, inv_id)
            sigma_val = validate_sigma_rule(scaffolds["sigma_dns.yml"])
            yara_val = validate_yara_rule(scaffolds["campaign_hunt.yar"])
            return jsonify(
                {
                    "sigma": scaffolds["sigma_dns.yml"],
                    "sigma_valid": sigma_val.valid,
                    "transpiled_queries": sigma_val.transpiled_queries,
                    "yara": scaffolds["campaign_hunt.yar"],
                    "yara_valid": yara_val.valid,
                }
            )
        return jsonify({"error": f"Unknown export format '{fmt}'."}), 400

    @app.post("/api/investigations/<inv_id>/watchtower")
    @require_token
    def distill_watchtower(inv_id: str):
        rule = watchtower.distill_from_investigation(store, inv_id)
        return jsonify(
            {
                "rule_id": rule.rule_id,
                "name": rule.name,
                "domain_regexes": rule.domain_regexes,
                "watched_prefixes": rule.watched_prefixes,
                "watched_exfil_tokens": rule.watched_exfil_tokens,
            }
        )

    @app.post("/api/extract-style")
    @require_token
    def api_extract_style():
        body = request.get_json(force=True) or {}
        text = str(body.get("example_text", "")).strip()
        pid = str(body.get("profile_id", "custom_user_style")).strip()
        name = str(body.get("name", "Custom User Style")).strip()
        if not text:
            return jsonify({"error": "example_text required."}), 400
        prof = extract_style_profile_from_texts([text], profile_id=pid, name=name)
        custom_profiles[prof.profile_id] = prof
        return jsonify({"profile_id": prof.profile_id, "sections": [s.heading for s in prof.sections], "profile": prof.to_dict()})

    @app.post("/api/hygiene")
    @require_token
    def api_hygiene():
        body = request.get_json(force=True) or {}
        val = str(body.get("indicator", "")).strip()
        et = _detect_seed_type(val)
        v = hygiene.evaluate(et, val, context={"cohosted_domain_count": int(body.get("cohosted", 0) or 0)})
        return jsonify(
            {
                "entity": f"{et.value}:{val}",
                "action": v.action.value,
                "score": v.pivot_quality_score,
                "category": v.category,
                "reason": v.reason,
                "reroute_suggestions": v.reroute_suggestions,
            }
        )

    @app.post("/api/poc-scan")
    @require_token
    def api_poc_scan():
        body = request.get_json(force=True) or {}
        code = str(body.get("code", ""))
        res = poc_scanner.scan_text(code, filename=str(body.get("filename", "poc.py")))
        return jsonify(
            {
                "verdict": res.verdict,
                "risk_score": res.risk_score,
                "findings": [
                    {"rule_id": f.rule_id, "severity": f.severity, "line": f.line_number, "summary": f.summary}
                    for f in res.findings
                ],
            }
        )

    @app.post("/api/ssvc")
    @require_token
    def api_ssvc():
        body = request.get_json(force=True) or {}
        dec = evaluate_ssvc(
            cve=str(body.get("cve", "CVE-2026-0001")),
            in_cisa_kev=bool(body.get("in_cisa_kev", False)),
            epss_score=float(body.get("epss_score", 0.0)),
            has_public_poc=bool(body.get("has_public_poc", False)),
            automatable=bool(body.get("automatable", False)),
            technical_impact=str(body.get("technical_impact", "partial")),
            mission_prevalence=str(body.get("mission_prevalence", "support")),
        )
        return jsonify({"cve": dec.cve, "action": dec.action, "exploitation": dec.exploitation, "rationale": dec.rationale})

    @app.post("/api/counter-ai")
    @require_token
    def api_counter_ai():
        body = request.get_json(force=True) or {}
        events = list(body.get("events") or [])
        res = analyze_telemetry_for_agentic_attack(events)
        return jsonify(
            {
                "verdict": res.verdict,
                "score": res.score,
                "commands_per_hour": res.commands_per_hour,
                "burst_interval_ratio": res.burst_interval_ratio,
                "tactics_observed": res.tactics_observed,
                "triggered_indicators": res.triggered_indicators,
                "recommended_actions": res.recommended_actions,
            }
        )

    return app
