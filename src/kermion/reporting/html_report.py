"""Self-Contained, 100% Air-Gapped Interactive HTML CTI Report Exporter.

Generates a single standalone `.html` file (zero external CDN scripts, zero external fonts)
that any CTI analyst or CISO can double-click locally or attach in Jira/Slack — even for TLP:RED cases:
  - Interactive Threat Reality Graph (inline SVG with click-to-inspect node details & zoom)
  - Clean rendered Intelligence Brief + ACH Competing Hypotheses visual comparison
  - Searchable IOC table with 1-click Copy Defanged, Copy Raw Blocklist & Download STIX 2.1
  - Ready-to-copy Sigma & YARA detection cards
  - Full SHA-256 Evidence Receipt & Admiralty provenance ledger
"""

from __future__ import annotations

import html
import json
import re
from typing import Any

from ..ach import ACHEvaluation
from ..exporters import export_detection_scaffolds, export_stix21_bundle
from ..models import HygieneAction
from ..storage import DualGraphStore
from .generator import (
    GeneratedReport,
    MicroSlotReportGenerator,
    compile_factsheet_from_store,
    load_persisted_report_sections,
)
from .profiles import StyleProfile, get_builtin_profile


def _simple_md_to_html(md: str) -> str:
    """Minimal, zero-dependency, XSS-safe Markdown-to-HTML converter for verified Kermion briefs."""
    lines = md.splitlines()
    out: list[str] = []
    in_ul = False
    in_table = False
    in_code = False
    code_buf: list[str] = []

    def _inline(text: str) -> str:
        esc = html.escape(text)
        esc = re.sub(r"`([^`]+)`", r"<code>\1</code>", esc)
        esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
        esc = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", esc)
        esc = re.sub(r"\[(F\d+)\]", r'<span class="cite">[\1]</span>', esc)
        esc = re.sub(
            r"\[(High|Moderate|Low)\s+Confidence\]",
            lambda m: f'<span class="conf conf-{m.group(1).lower()}">{m.group(1)} Confidence</span>',
            esc,
        )
        return esc

    def _close_lists() -> None:
        nonlocal in_ul, in_table
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if in_table:
            out.append("</tbody></table></div>")
            in_table = False

    i = 0
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()

        if stripped.startswith("```"):
            if in_code:
                out.append(f'<pre class="code-block"><code>{html.escape(chr(10).join(code_buf))}</code></pre>')
                code_buf = []
                in_code = False
            else:
                _close_lists()
                in_code = True
            i += 1
            continue
        if in_code:
            code_buf.append(raw)
            i += 1
            continue

        if not stripped:
            _close_lists()
            i += 1
            continue

        if stripped.startswith(">"):
            _close_lists()
            out.append(f'<div class="callout">{_inline(stripped.lstrip(">").strip())}</div>')
            i += 1
            continue

        m_h = re.match(r"^(#{1,4})\s+(.+)$", stripped)
        if m_h:
            _close_lists()
            lvl = len(m_h.group(1))
            out.append(f"<h{lvl}>{_inline(m_h.group(2))}</h{lvl}>")
            i += 1
            continue

        if stripped == "---":
            _close_lists()
            out.append("<hr/>")
            i += 1
            continue

        # Markdown table
        if stripped.startswith("|") and stripped.endswith("|"):
            cells = [c.strip() for c in stripped.strip("|").split("|")]
            if not in_table:
                _close_lists()
                # Look ahead for separator row
                if i + 1 < len(lines) and re.match(r"^\|[\s:\-|]+\|$", lines[i + 1].strip()):
                    in_table = True
                    hdr = "".join(f"<th>{_inline(c)}</th>" for c in cells)
                    out.append(f'<div class="table-wrap"><table><thead><tr>{hdr}</tr></thead><tbody>')
                    i += 2
                    continue
            else:
                row_html = "".join(f"<td>{_inline(c)}</td>" for c in cells)
                out.append(f"<tr>{row_html}</tr>")
                i += 1
                continue

        if stripped.startswith(("* ", "- ")):
            if in_table:
                out.append("</tbody></table></div>")
                in_table = False
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            out.append(f"<li>{_inline(stripped[2:])}</li>")
            i += 1
            continue

        _close_lists()
        out.append(f"<p>{_inline(stripped)}</p>")
        i += 1

    _close_lists()
    if in_code and code_buf:
        out.append(f'<pre class="code-block"><code>{html.escape(chr(10).join(code_buf))}</code></pre>')
    return "\n".join(out)


def render_interactive_html_report(
    store: DualGraphStore,
    investigation_id: str,
    report: GeneratedReport | None = None,
    ach: ACHEvaluation | None = None,
    profile: StyleProfile | None = None,
    custom_sections: dict[str, str] | None = None,
) -> str:
    """Compile a self-contained, air-gapped interactive HTML CTI dossier for a stored investigation."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    overlaps = store.find_silent_overlaps(inv.id)
    fs = compile_factsheet_from_store(store, inv.id, ach=ach, overlaps=overlaps)
    used_profile = profile or get_builtin_profile("campaign_attribution")
    merged_sections = {**load_persisted_report_sections(store, inv.id), **(custom_sections or {})}
    gen_helper = MicroSlotReportGenerator()
    gen_report = report or gen_helper.generate(
        fs, used_profile, custom_sections=merged_sections or None
    )
    safe_objective = gen_helper._defang_objective_text(inv.objective, fs, used_profile)

    entities = store.get_investigation_entities(inv.id)
    rels = store.get_investigation_relationships(inv.id)
    receipts = store.get_investigation_receipts(inv.id)
    exp_nodes = store.get_exploration_nodes(inv.id)
    audit_ok, audit_count, _ = store.verify_audit_chain()
    detections = export_detection_scaffolds(store, inv.id)
    stix_json = export_stix21_bundle(store, inv.id)

    traps_filtered = sum(1 for e in entities if e.hygiene_status != HygieneAction.ALLOW)
    inj_caught = sum(1 for r in receipts if r.prompt_injection_hit)
    clean_iocs = [i for i in fs.indicators if i.ioc_type not in ("attack_pattern", "cve")]
    defanged_list = "\n".join(i.display_value for i in clean_iocs)
    raw_list = "\n".join(i.technical_value for i in clean_iocs)

    timeline_stamps = sorted(
        {
            ts
            for ts in (
                [e.first_observed_at for e in entities if e.first_observed_at]
                + [r.observed_at for r in rels if r.observed_at]
            )
            if ts
        }
    )

    graph_payload = {
        "timeline": timeline_stamps,
        "nodes": [
            {
                "id": e.id,
                "type": e.entity_type.value,
                "label": e.canonical_value,
                "hygiene": e.hygiene_status.value,
                "hygiene_reason": e.hygiene_reason or "",
                "score": e.pivot_quality_score,
                "first_seen": e.first_observed_at,
                "valid_from": e.valid_from,
                "attrs": e.attributes,
            }
            for e in entities
        ],
        "edges": [
            {
                "source": r.source_entity_id,
                "target": r.target_entity_id,
                "rel": r.rel_type.value,
                "admiralty": r.admiralty_grade,
                "observed_at": r.observed_at,
            }
            for r in rels
        ],
    }

    tlp_class = {
        "CLEAR": "tlp-clear",
        "GREEN": "tlp-green",
        "AMBER": "tlp-amber",
        "AMBER+STRICT": "tlp-amber",
        "RED": "tlp-red",
    }.get(inv.tlp_level.value, "tlp-clear")

    brief_html = _simple_md_to_html(gen_report.markdown)

    # Build IOC table rows
    ioc_rows_html = []
    for ind in fs.indicators:
        cites = " ".join(f'<span class="cite">[{fid}]</span>' for fid in ind.fact_ids) or "—"
        ioc_rows_html.append(
            f'<tr data-search="{html.escape((ind.ioc_type + " " + ind.technical_value + " " + ind.display_value + " " + ind.role).lower())}">'
            f'<td><code>{html.escape(ind.ioc_type)}</code></td>'
            f'<td><code>{html.escape(ind.display_value)}</code></td>'
            f'<td><code>{html.escape(ind.role)}</code></td>'
            f'<td>{html.escape(ind.first_seen_utc or "—")}</td>'
            f"<td>{cites}</td></tr>"
        )

    # Build Hunting Leads rows (strictly segregated from actionable Confirmed IOCs!)
    lead_rows_html = []
    for ld in fs.hunting_leads:
        cites = " ".join(f'<span class="cite">[{fid}]</span>' for fid in ld.fact_ids) or "—"
        lead_rows_html.append(
            f'<tr>'
            f'<td><code>{html.escape(ld.ioc_type)}</code></td>'
            f'<td><code>{html.escape(ld.display_value)}</code></td>'
            f'<td><span class="pill warn">{html.escape(ld.role)}</span></td>'
            f"<td>{cites}</td></tr>"
        )
    leads_card_html = (
        f'<div class="card">'
        f'<div class="card-head"><strong>Unverified Hunting Leads (Do Not Block Without Corroboration)</strong>'
        f'<span class="pill warn">{len(lead_rows_html)} lead(s) excluded from SIEM blocklist</span></div>'
        f'<div class="table-wrap"><table><thead><tr><th>Type</th><th>Lead (Defanged)</th><th>Basis</th><th>Citations</th></tr></thead>'
        f'<tbody>{"".join(lead_rows_html)}</tbody></table></div></div>'
        if lead_rows_html
        else ""
    )

    # Build Detections HTML
    det_cards: list[str] = []
    for idx, (fname, code) in enumerate(detections.items()):
        det_cards.append(
            f'<div class="card">'
            f'<div class="card-head"><strong>{html.escape(fname)}</strong>'
            f'<button class="btn" onclick="copyTextById(\'det-{idx}\', this)">Copy Rule</button></div>'
            f'<pre class="code-block" id="det-{idx}"><code>{html.escape(code.strip())}</code></pre>'
            f"</div>"
        )

    # Build Receipts HTML
    rec_rows: list[str] = []
    for r in receipts:
        inj_badge = '<span class="pill bad">INJECTION QUARANTINED</span>' if r.prompt_injection_hit else '<span class="pill ok">CLEAN</span>'
        rec_rows.append(
            f"<tr>"
            f"<td><code>{html.escape(r.source_name)}</code></td>"
            f'<td><span class="pill">{html.escape(r.source_reliability)}</span></td>'
            f"<td>{inj_badge}</td>"
            f"<td><code>{html.escape(r.content_sha256[:20])}…</code></td>"
            f"<td>{html.escape(r.collected_at)}</td>"
            f"</tr>"
        )

    # Build Exploration Lineage HTML (defang live IPs/URLs inside Goal & node titles!)
    exp_rows: list[str] = []
    for n in exp_nodes[:60]:
        safe_title = gen_helper._defang_objective_text(n.title, fs, used_profile)
        exp_rows.append(
            f'<div class="lineage-item">'
            f'<span class="pill">{html.escape(n.node_type.value.upper())}</span> '
            f'<strong>{html.escape(safe_title)}</strong> '
            f'<span class="muted">(hop {n.hop_depth} · {html.escape(n.admiralty_grade or "—")})</span>'
            f"</div>"
        )

    # Escape </script> inside embedded JSON safely
    graph_json_safe = json.dumps(graph_payload, ensure_ascii=False).replace("</", "<\\/")
    stix_json_safe = json.dumps(stix_json, ensure_ascii=False).replace("</", "<\\/")

    inj_banner = (
        f'<div class="alert-banner">SECURITY NOTICE: Kermion ML Cascade quarantined {inj_caught} indirect prompt-injection payload(s) inside external source data before analysis.</div>'
        if inj_caught
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none';" />
<title>Kermion CTI Dossier — {html.escape(inv.title)}</title>
<style>
  :root {{
    --bg: #0b0f17; --panel: #121926; --card: #182132; --border: #263348;
    --text: #e6edf3; --muted: #8b9bb4; --accent: #58a6ff;
    --ok: #3fb950; --warn: #d29922; --bad: #f85149; --purple: #bc8cff;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }}
  .wrap {{ max-width: 1220px; margin: 0 auto; padding: 24px 20px 60px; }}
  header {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 20px 24px; margin-bottom: 18px; }}
  .top-row {{ display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 12px; margin-bottom: 10px; }}
  .brand {{ font-size: 13px; letter-spacing: 1.2px; font-weight: 700; color: var(--accent); text-transform: uppercase; }}
  .badges {{ display: flex; flex-wrap: wrap; gap: 8px; }}
  .pill {{ display: inline-block; font-size: 11px; font-weight: 700; padding: 3px 9px; border-radius: 999px; border: 1px solid var(--border); background: #1d283a; }}
  .pill.ok {{ color: var(--ok); border-color: var(--ok); }}
  .pill.warn {{ color: var(--warn); border-color: var(--warn); }}
  .pill.bad {{ color: var(--bad); border-color: var(--bad); }}
  .tlp-clear {{ color: #e6edf3; border-color: #8b9bb4; }}
  .tlp-green {{ color: var(--ok); border-color: var(--ok); }}
  .tlp-amber {{ color: var(--warn); border-color: var(--warn); }}
  .tlp-red {{ color: var(--bad); border-color: var(--bad); background: rgba(248,81,73,0.14); }}
  h1 {{ margin: 4px 0 8px; font-size: 22px; }}
  .subtitle {{ color: var(--muted); font-size: 13px; margin: 0; }}
  .alert-banner {{ background: rgba(248,81,73,0.12); border: 1px solid var(--bad); color: #ffb4ae; padding: 11px 16px; border-radius: 9px; margin-bottom: 16px; font-size: 13px; font-weight: 600; }}
  .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 12px; margin-bottom: 18px; }}
  .kpi {{ background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px; }}
  .kpi-val {{ font-size: 24px; font-weight: 700; color: var(--text); }}
  .kpi-lbl {{ font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }}
  .tabs {{ display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }}
  .tab {{ background: var(--panel); color: var(--muted); border: 1px solid var(--border); border-radius: 8px; padding: 8px 14px; font-size: 13px; font-weight: 600; cursor: pointer; }}
  .tab.active {{ background: #1f6feb; border-color: #388bfd; color: #fff; }}
  .pane {{ display: none; }}
  .pane.active {{ display: block; }}
  .card {{ background: var(--panel); border: 1px solid var(--border); border-radius: 12px; padding: 18px 22px; margin-bottom: 16px; }}
  .card-head {{ display: flex; align-items: center; justify-content: space-between; gap: 10px; margin-bottom: 10px; }}
  .btn {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 6px 12px; font-size: 12px; font-weight: 600; cursor: pointer; }}
  .btn:hover {{ border-color: var(--accent); color: var(--accent); }}
  .btn.primary {{ background: #1f6feb; border-color: #388bfd; color: #fff; }}
  .toolbar {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }}
  input.search {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 7px 12px; font-size: 13px; min-width: 240px; flex: 1; }}
  .table-wrap {{ overflow-x: auto; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin: 10px 0; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px; }}
  code {{ background: #1c2638; padding: 2px 6px; border-radius: 5px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; color: #a5d6ff; }}
  pre.code-block {{ background: #090d14; border: 1px solid var(--border); border-radius: 8px; padding: 12px 14px; overflow-x: auto; font-size: 12px; line-height: 1.45; }}
  pre.code-block code {{ background: transparent; padding: 0; color: #c9d1d9; }}
  .callout {{ border-left: 3px solid var(--accent); background: rgba(88,166,255,0.08); padding: 8px 12px; border-radius: 0 8px 8px 0; margin: 10px 0; font-size: 13px; }}
  .cite {{ color: var(--accent); font-weight: 700; font-size: 11px; }}
  .conf {{ display: inline-block; font-size: 11px; font-weight: 700; padding: 1px 7px; border-radius: 6px; margin-right: 4px; }}
  .conf-high {{ background: rgba(63,185,80,0.15); color: var(--ok); border: 1px solid var(--ok); }}
  .conf-moderate {{ background: rgba(210,153,34,0.15); color: var(--warn); border: 1px solid var(--warn); }}
  .conf-low {{ background: rgba(248,81,73,0.15); color: var(--bad); border: 1px solid var(--bad); }}
  .graph-grid {{ display: grid; grid-template-columns: 1fr 310px; gap: 14px; }}
  @media (max-width: 900px) {{ .graph-grid {{ grid-template-columns: 1fr; }} }}
  svg.graph {{ width: 100%; height: 520px; background: radial-gradient(circle at center, #131c2e 0%, #090d14 100%); border: 1px solid var(--border); border-radius: 10px; }}
  .inspector {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; font-size: 12px; overflow: auto; max-height: 520px; }}
  .legend {{ display: flex; flex-wrap: wrap; gap: 12px; font-size: 12px; color: var(--muted); margin-top: 8px; }}
  .dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 5px; vertical-align: middle; }}
  .lineage-item {{ padding: 7px 0; border-bottom: 1px solid var(--border); font-size: 13px; }}
  .muted {{ color: var(--muted); }}
  .brief-body h1 {{ display: none; }}
  .brief-body h2 {{ margin-top: 22px; font-size: 17px; border-bottom: 1px solid var(--border); padding-bottom: 6px; color: #f0f6fc; }}
  .brief-body ul {{ padding-left: 20px; }}
  .brief-body li {{ margin-bottom: 6px; }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="top-row">
      <div class="brand">KERMION · Evidence-Backed CTI Dossier (Air-Gapped HTML)</div>
      <div class="badges">
        <span class="pill {tlp_class}">TLP:{html.escape(inv.tlp_level.value)}</span>
        <span class="pill">PAP:{html.escape(inv.pap_mode.value)}</span>
        <span class="pill {'ok' if gen_report.overall_lint_passed else 'warn'}">Anti-Slop Score: {gen_report.overall_quality_score}/100</span>
        <span class="pill {'ok' if audit_ok else 'bad'}">Audit Chain: {'VERIFIED' if audit_ok else 'TAMPERED'} ({audit_count})</span>
      </div>
    </div>
    <h1>{html.escape(inv.title)}</h1>
    <p class="subtitle"><strong>Objective:</strong> {html.escape(safe_objective)} · <strong>Case ID:</strong> <code>{html.escape(inv.id[:8])}</code> · <strong>Generated (UTC):</strong> <code>{html.escape(fs.generated_utc)}</code></p>
  </header>

  {inj_banner}

  <div class="kpis">
    <div class="kpi"><div class="kpi-val">{len(entities)}</div><div class="kpi-lbl">Graph Entities</div></div>
    <div class="kpi"><div class="kpi-val">{len(clean_iocs)}</div><div class="kpi-lbl">Actionable IOCs</div></div>
    <div class="kpi"><div class="kpi-val">{traps_filtered}</div><div class="kpi-lbl">CDN / Noise Traps Filtered</div></div>
    <div class="kpi"><div class="kpi-val">{len(receipts)}</div><div class="kpi-lbl">SHA-256 Receipts</div></div>
    <div class="kpi"><div class="kpi-val">{inj_caught}</div><div class="kpi-lbl">Injections Quarantined</div></div>
  </div>

  <div class="tabs">
    <button class="tab active" onclick="showTab('brief', this)">1. Intelligence Brief &amp; ACH</button>
    <button class="tab" onclick="showTab('graph', this)">2. Interactive Threat Graph</button>
    <button class="tab" onclick="showTab('iocs', this)">3. IOCs &amp; 1-Click Copy</button>
    <button class="tab" onclick="showTab('detections', this)">4. Detections (Sigma / YARA)</button>
    <button class="tab" onclick="showTab('receipts', this)">5. SHA-256 Receipts &amp; Lineage</button>
  </div>

  <section id="pane-brief" class="pane active">
    <div class="card brief-body">{brief_html}</div>
  </section>

  <section id="pane-graph" class="pane">
    <div class="card">
      <div class="card-head">
        <strong>Threat Reality Graph &amp; Temporal Replay (Click any node to inspect hygiene &amp; attributes)</strong>
        <div>
          <button class="btn" onclick="zoomGraph(1.2)">Zoom +</button>
          <button class="btn" onclick="zoomGraph(0.83)">Zoom -</button>
          <button class="btn" onclick="resetZoom()">Reset</button>
        </div>
      </div>
      <div class="toolbar" style="background:var(--card);border:1px solid var(--border);border-radius:9px;padding:8px 12px;">
        <button class="btn primary" id="replayPlayBtn" onclick="toggleReplay()">Play Replay</button>
        <input type="range" id="timeSlider" min="0" max="{max(0, len(timeline_stamps) - 1)}" value="{max(0, len(timeline_stamps) - 1)}" oninput="onTimeSlider(this.value)" style="flex:1;accent-color:#58a6ff;cursor:pointer;" />
        <span class="pill" id="timeReadout">Full Timeline ({len(entities)} nodes)</span>
      </div>
      <div class="graph-grid">
        <div>
          <svg id="graphSvg" class="graph" viewBox="0 0 860 520"></svg>
          <div class="legend">
            <span><i class="dot" style="background:#3fb950"></i>Clean Observable (ALLOW)</span>
            <span><i class="dot" style="background:#d29922"></i>CDN / Proxy Trap (REROUTE)</span>
            <span><i class="dot" style="background:#f85149"></i>Sinkhole / Private (BLOCK)</span>
            <span><i class="dot" style="background:#bc8cff"></i>CVE / MITRE ATT&amp;CK / Campaign</span>
          </div>
        </div>
        <div class="inspector" id="nodeInspector">
          <strong>Node Inspector</strong>
          <p class="muted">Click a node in the Threat Reality Graph to inspect its canonical value, Pivot Hygiene status, Pivot Quality Score, and enrichment attributes.</p>
        </div>
      </div>
    </div>
  </section>

  <section id="pane-iocs" class="pane">
    <div class="card">
      <div class="toolbar">
        <input class="search" id="iocFilter" placeholder="Filter IOCs (domain, CVE, TTP, role)..." oninput="filterIocs()" />
        <button class="btn primary" onclick="copyLiteral('defanged', this)">Copy Defanged IOCs</button>
        <button class="btn" onclick="copyLiteral('raw', this)">Copy Raw Blocklist (SIEM)</button>
        <button class="btn" onclick="downloadStix()">Download STIX 2.1 JSON</button>
      </div>
      <div class="table-wrap">
        <table id="iocTable">
          <thead><tr><th>Type</th><th>Indicator (Defanged)</th><th>Role</th><th>First Seen (UTC)</th><th>Citations</th></tr></thead>
          <tbody>{''.join(ioc_rows_html) or '<tr><td colspan="5" class="muted">No actionable indicators extracted.</td></tr>'}</tbody>
        </table>
      </div>
      <textarea id="buf-defanged" style="display:none">{html.escape(defanged_list)}</textarea>
      <textarea id="buf-raw" style="display:none">{html.escape(raw_list)}</textarea>
    </div>
    {leads_card_html}
  </section>

  <section id="pane-detections" class="pane">
    {''.join(det_cards) or '<div class="card muted">No detection rules generated for this investigation.</div>'}
  </section>

  <section id="pane-receipts" class="pane">
    <div class="card">
      <h2 style="margin-top:0">Cryptographic Evidence Receipts (SHA-256)</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Source</th><th>Admiralty</th><th>Safety Status</th><th>Receipt SHA-256</th><th>Collected (UTC)</th></tr></thead>
          <tbody>{''.join(rec_rows) or '<tr><td colspan="5" class="muted">No receipts recorded.</td></tr>'}</tbody>
        </table>
      </div>
    </div>
    <div class="card">
      <h2 style="margin-top:0">Investigation Exploration Lineage</h2>
      {''.join(exp_rows) or '<p class="muted">No exploration nodes recorded.</p>'}
    </div>
  </section>
</div>

<script>
const GRAPH_DATA = {graph_json_safe};
const STIX_BUNDLE = {stix_json_safe};
let graphScale = 1.0;
let replayStepIdx = Math.max(0, (GRAPH_DATA.timeline || []).length - 1);
let replayTimer = null;

function onTimeSlider(val) {{
  replayStepIdx = parseInt(val, 10) || 0;
  renderGraph();
}}

function toggleReplay() {{
  const tl = GRAPH_DATA.timeline || [];
  const btn = document.getElementById('replayPlayBtn');
  const slider = document.getElementById('timeSlider');
  if (replayTimer) {{
    clearInterval(replayTimer);
    replayTimer = null;
    if (btn) btn.textContent = 'Play Replay';
    return;
  }}
  if (tl.length <= 1) {{
    renderGraph();
    return;
  }}
  if (replayStepIdx >= tl.length - 1) replayStepIdx = 0;
  if (slider) slider.value = String(replayStepIdx);
  if (btn) btn.textContent = 'Pause Replay';
  renderGraph();
  replayTimer = setInterval(() => {{
    if (replayStepIdx >= tl.length - 1) {{
      clearInterval(replayTimer);
      replayTimer = null;
      if (btn) btn.textContent = 'Play Replay';
      return;
    }}
    replayStepIdx += 1;
    if (slider) slider.value = String(replayStepIdx);
    renderGraph();
  }}, 650);
}}

function showTab(name, btn) {{
  document.querySelectorAll('.pane').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
  document.getElementById('pane-' + name).classList.add('active');
  btn.classList.add('active');
  if (name === 'graph') renderGraph();
}}

function filterIocs() {{
  const q = document.getElementById('iocFilter').value.trim().toLowerCase();
  document.querySelectorAll('#iocTable tbody tr').forEach(tr => {{
    const s = tr.getAttribute('data-search') || '';
    tr.style.display = (!q || s.includes(q)) ? '' : 'none';
  }});
}}

function copyTextById(elId, btn) {{
  const text = document.getElementById(elId).innerText;
  navigator.clipboard.writeText(text).then(() => flashBtn(btn, 'Copied!'));
}}

function copyLiteral(which, btn) {{
  const text = document.getElementById('buf-' + which).value;
  navigator.clipboard.writeText(text).then(() => flashBtn(btn, 'Copied!'));
}}

function flashBtn(btn, label) {{
  const orig = btn.textContent;
  btn.textContent = label;
  setTimeout(() => btn.textContent = orig, 1400);
}}

function downloadStix() {{
  const blob = new Blob([STIX_BUNDLE], {{ type: 'application/json' }});
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'kermion_stix21_{html.escape(inv.id[:8])}.json';
  a.click();
}}

function zoomGraph(factor) {{
  graphScale = Math.max(0.5, Math.min(2.4, graphScale * factor));
  renderGraph();
}}

function resetZoom() {{
  graphScale = 1.0;
  renderGraph();
}}

function nodeColor(n) {{
  if (n.hygiene === 'block') return '#f85149';
  if (n.hygiene === 'reroute') return '#d29922';
  if (['cve', 'attack_pattern', 'campaign', 'intrusion_set'].includes(n.type)) return '#bc8cff';
  return '#3fb950';
}}

function renderGraph() {{
  const svg = document.getElementById('graphSvg');
  while (svg.firstChild) svg.removeChild(svg.firstChild);
  const allNodes = GRAPH_DATA.nodes || [];
  const allEdges = GRAPH_DATA.edges || [];
  const tl = GRAPH_DATA.timeline || [];
  const cutoff = (tl.length > 0 && replayStepIdx < tl.length) ? tl[replayStepIdx] : '';

  const nodes = cutoff ? allNodes.filter(n => !n.first_seen || n.first_seen <= cutoff) : allNodes;
  const visibleIds = new Set(nodes.map(n => n.id));
  const edges = allEdges.filter(e => visibleIds.has(e.source) && visibleIds.has(e.target) && (!cutoff || !e.observed_at || e.observed_at <= cutoff));

  const readout = document.getElementById('timeReadout');
  if (readout) {{
    if (!tl.length) {{
      readout.textContent = `Full Timeline (${{nodes.length}} nodes)`;
    }} else {{
      const shortTs = String(cutoff || tl[tl.length - 1]).slice(0, 19).replace('T', ' ') + 'Z';
      readout.textContent = `Step ${{replayStepIdx + 1}}/${{tl.length}} · ${{shortTs}} (${{nodes.length}}/${{allNodes.length}} nodes)`;
    }}
  }}

  const cx = 430, cy = 260;
  const g = document.createElementNS('http://www.w3.org/2000/svg', 'g');
  g.setAttribute('transform', `translate(${{cx * (1 - graphScale)}},${{cy * (1 - graphScale)}}) scale(${{graphScale}})`);

  // Compute deterministic coordinates over allNodes so entities never jump during Temporal Replay!
  const pos = {{}};
  allNodes.forEach((n, idx) => {{
    if (idx === 0) {{
      pos[n.id] = {{ x: cx, y: cy }};
    }} else {{
      const ring = idx <= 8 ? 145 : 225;
      const countInRing = idx <= 8 ? Math.min(8, allNodes.length - 1) : Math.max(1, allNodes.length - 9);
      const angle = ((idx <= 8 ? idx - 1 : idx - 9) / countInRing) * Math.PI * 2 - Math.PI / 2;
      pos[n.id] = {{ x: cx + Math.cos(angle) * ring * 1.35, y: cy + Math.sin(angle) * ring * 0.92 }};
    }}
  }});

  edges.forEach(e => {{
    const p1 = pos[e.source], p2 = pos[e.target];
    if (!p1 || !p2) return;
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    line.setAttribute('x1', p1.x); line.setAttribute('y1', p1.y);
    line.setAttribute('x2', p2.x); line.setAttribute('y2', p2.y);
    line.setAttribute('stroke', '#334663'); line.setAttribute('stroke-width', '1.6');
    g.appendChild(line);

    const txt = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    txt.setAttribute('x', (p1.x + p2.x) / 2);
    txt.setAttribute('y', (p1.y + p2.y) / 2 - 4);
    txt.setAttribute('fill', '#6f82a0');
    txt.setAttribute('font-size', '9');
    txt.setAttribute('text-anchor', 'middle');
    txt.textContent = e.rel;
    g.appendChild(txt);
  }});

  nodes.forEach(n => {{
    const p = pos[n.id];
    const grp = document.createElementNS('http://www.w3.org/2000/svg', 'g');
    grp.style.cursor = 'pointer';
    grp.onclick = () => {{
      const box = document.getElementById('nodeInspector');
      box.textContent = '';

      const hdr = document.createElement('strong');
      hdr.textContent = String(n.type || '').toUpperCase();
      box.appendChild(hdr);
      box.appendChild(document.createElement('br'));

      const lblCode = document.createElement('code');
      lblCode.textContent = String(n.label || '');
      box.appendChild(lblCode);

      const metaP = document.createElement('p');
      const hPill = document.createElement('span');
      hPill.className = 'pill';
      hPill.textContent = 'Hygiene: ' + String(n.hygiene || '').toUpperCase();
      const sPill = document.createElement('span');
      sPill.className = 'pill';
      sPill.textContent = 'PQS: ' + String(n.score ?? '');
      metaP.appendChild(hPill);
      metaP.appendChild(document.createTextNode(' '));
      metaP.appendChild(sPill);
      box.appendChild(metaP);

      if (n.hygiene_reason) {{
        const reasonP = document.createElement('p');
        reasonP.className = 'muted';
        reasonP.textContent = String(n.hygiene_reason);
        box.appendChild(reasonP);
      }}

      const pre = document.createElement('pre');
      pre.className = 'code-block';
      const codeEl = document.createElement('code');
      codeEl.textContent = JSON.stringify(n.attrs || {{}}, null, 2);
      pre.appendChild(codeEl);
      box.appendChild(pre);
    }};

    const c = document.createElementNS('http://www.w3.org/2000/svg', 'circle');
    c.setAttribute('cx', p.x); c.setAttribute('cy', p.y);
    c.setAttribute('r', n.hygiene === 'allow' ? 16 : 13);
    c.setAttribute('fill', nodeColor(n));
    c.setAttribute('fill-opacity', '0.22');
    c.setAttribute('stroke', nodeColor(n));
    c.setAttribute('stroke-width', '2');
    grp.appendChild(c);

    const lbl = document.createElementNS('http://www.w3.org/2000/svg', 'text');
    lbl.setAttribute('x', p.x); lbl.setAttribute('y', p.y + 28);
    lbl.setAttribute('fill', '#d5e0ee');
    lbl.setAttribute('font-size', '11');
    lbl.setAttribute('text-anchor', 'middle');
    lbl.textContent = n.label.length > 26 ? n.label.slice(0, 24) + '…' : n.label;
    grp.appendChild(lbl);
    g.appendChild(grp);
  }});

  svg.appendChild(g);
}}
</script>
</body>
</html>
"""
