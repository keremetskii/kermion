#!/usr/bin/env python3
"""Kermion Project Roadmap & Backlog Tracker.

Single source of truth: `roadmap/backlog.json`
Generates:
  - Interactive offline HTML Kanban + Roadmap Dashboard (`roadmap/dashboard.html`)
  - Clean auto-synced Markdown status board (`roadmap/BOARD.md`)
  - GitHub Issues export (`roadmap/github_issues_export.json`) for open-source launch
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import html
import json
from pathlib import Path
import sys
from typing import Any

import click


ROOT = Path(__file__).resolve().parent.parent
BACKLOG_PATH = ROOT / "roadmap" / "backlog.json"
DASHBOARD_HTML_PATH = ROOT / "roadmap" / "dashboard.html"
BOARD_MD_PATH = ROOT / "roadmap" / "BOARD.md"
GH_EXPORT_PATH = ROOT / "roadmap" / "github_issues_export.json"

STATUS_ORDER = ["done", "in_progress", "next", "planned", "idea"]
STATUS_LABELS = {
    "done": "Done",
    "in_progress": "In Progress",
    "next": "Next Up",
    "planned": "Planned",
    "idea": "Idea / Parking",
}


def load_backlog() -> dict[str, Any]:
    return json.loads(BACKLOG_PATH.read_text(encoding="utf-8"))


def save_backlog(data: dict[str, Any]) -> None:
    data["updated_at"] = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    BACKLOG_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def render_board_markdown(data: dict[str, Any]) -> str:
    items = data["items"]
    epics = {e["id"]: e for e in data["epics"]}
    counts = Counter(i["status"] for i in items)
    total = len(items)
    done = counts["done"]
    pct = round((done / total) * 100, 1) if total else 0.0

    lines = [
        f"# {data['project']} — Roadmap & Feature Board",
        "",
        f"**Updated:** {data['updated_at']}  ",
        f"**Progress:** `{done}/{total}` done (`{pct}%`) · `In Progress`: {counts['in_progress']} · `Next Up`: {counts['next']} · `Planned`: {counts['planned']} · `Idea`: {counts['idea']}  ",
        "**Visual Dashboard:** open `roadmap/dashboard.html` in any browser (auto-generated from `roadmap/backlog.json`).",
        "",
        "---",
        "",
        "## Progress by Phase",
        "",
        "| Phase | Done | In Progress | Next Up | Planned / Idea | Total | Completion |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]

    for phase in ("Phase 0", "MVP v0.1", "v0.5", "v1.0"):
        p_items = [i for i in items if i["phase"] == phase]
        p_done = sum(1 for i in p_items if i["status"] == "done")
        p_ip = sum(1 for i in p_items if i["status"] == "in_progress")
        p_next = sum(1 for i in p_items if i["status"] == "next")
        p_rest = len(p_items) - p_done - p_ip - p_next
        p_pct = f"{round((p_done / len(p_items)) * 100)}%" if p_items else "0%"
        lines.append(f"| **{phase}** | {p_done} | {p_ip} | {p_next} | {p_rest} | {len(p_items)} | **{p_pct}** |")

    lines.extend(["", "## Epics Overview", ""])
    for eid, epic in epics.items():
        e_items = [i for i in items if i["epic"] == eid]
        e_done = sum(1 for i in e_items if i["status"] == "done")
        lines.append(f"### {eid} · {epic['name']} (`{e_done}/{len(e_items)}` done)")
        lines.append(f"*{epic['description']}*")
        lines.append("")
        lines.append("| ID | Status | Phase | Prio | Feature | Module |")
        lines.append("| :--- | :--- | :--- | :--- | :--- | :--- |")
        for it in e_items:
            lines.append(
                f"| `{it['id']}` | `{it['status']}` | {it['phase']} | `{it['priority']}` | {it['title']} | `{it['module']}` |"
            )
        lines.append("")

    return "\n".join(lines)


def render_dashboard_html(data: dict[str, Any]) -> str:
    payload_json = json.dumps(data, ensure_ascii=False)
    title = html.escape(data["project"])
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>{title} — Roadmap & Feature Tracker</title>
<style>
  :root {{
    --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e;
    --done: #2ea043; --ip: #d29922; --next: #58a6ff; --planned: #a371f7; --idea: #6e7681;
  }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: var(--bg); color: var(--text); padding: 24px; }}
  h1 {{ margin: 0 0 6px; font-size: 24px; }}
  .sub {{ color: var(--muted); font-size: 13px; margin-bottom: 18px; }}
  .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 20px; }}
  .stat {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 14px; }}
  .stat .num {{ font-size: 26px; font-weight: 700; }}
  .stat .lbl {{ color: var(--muted); font-size: 12px; margin-top: 2px; }}
  .controls {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 18px; }}
  input, select {{ background: var(--card); color: var(--text); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; font-size: 13px; }}
  input {{ min-width: 240px; flex: 1; }}
  .board {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 14px; align-items: start; }}
  .col {{ background: #11161d; border: 1px solid var(--border); border-radius: 10px; padding: 12px; }}
  .col-hdr {{ display: flex; justify-content: space-between; align-items: center; font-weight: 600; font-size: 14px; margin-bottom: 10px; padding-bottom: 8px; border-bottom: 1px solid var(--border); }}
  .badge {{ font-size: 11px; padding: 2px 7px; border-radius: 999px; font-weight: 600; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; margin-bottom: 10px; }}
  .card-top {{ display: flex; justify-content: space-between; gap: 6px; font-size: 11px; color: var(--muted); margin-bottom: 5px; }}
  .card-title {{ font-size: 13px; line-height: 1.4; margin-bottom: 8px; }}
  .tags {{ display: flex; flex-wrap: wrap; gap: 5px; font-size: 11px; }}
  .tag {{ background: #21262d; border: 1px solid var(--border); border-radius: 6px; padding: 2px 6px; color: var(--muted); }}
  .p0 {{ color: #ff7b72; border-color: #f85149; }}
  .p1 {{ color: #d29922; border-color: #9e6a03; }}
  .phase-bar {{ margin-bottom: 20px; display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 10px; }}
  .pbox {{ background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }}
  .bar-bg {{ height: 8px; background: #21262d; border-radius: 99px; overflow: hidden; margin-top: 6px; }}
  .bar-fill {{ height: 100%; background: var(--done); }}
</style>
</head>
<body>
  <h1 id="title"></h1>
  <div class="sub" id="subtitle"></div>
  <div class="stats" id="stats"></div>
  <div class="phase-bar" id="phases"></div>
  <div class="controls">
    <input id="q" type="text" placeholder="Search feature, ID, module..." />
    <select id="phaseFilter"><option value="">All Phases</option></select>
    <select id="epicFilter"><option value="">All Epics</option></select>
    <select id="prioFilter"><option value="">All Priorities</option><option>P0</option><option>P1</option><option>P2</option><option>P3</option></select>
  </div>
  <div class="board" id="board"></div>

<script>
const DATA = {payload_json};
const STATUSES = [
  ["done", "Done", "#2ea043"],
  ["in_progress", "In Progress", "#d29922"],
  ["next", "Next Up", "#58a6ff"],
  ["planned", "Planned", "#a371f7"],
  ["idea", "Idea / Backlog", "#6e7681"]
];
const epicMap = Object.fromEntries(DATA.epics.map(e => [e.id, e]));
document.getElementById("title").textContent = DATA.project + " — Live Feature & Task Tracker";
document.getElementById("subtitle").textContent = "Source of truth: roadmap/backlog.json · Version " + DATA.version + " · Updated " + DATA.updated_at;

["Phase 0", "MVP v0.1", "v0.5", "v1.0"].forEach(p => {{
  const opt = document.createElement("option"); opt.value = p; opt.textContent = p;
  document.getElementById("phaseFilter").appendChild(opt);
}});
DATA.epics.forEach(e => {{
  const opt = document.createElement("option"); opt.value = e.id; opt.textContent = e.id + " · " + e.name;
  document.getElementById("epicFilter").appendChild(opt);
}});

function render() {{
  const q = document.getElementById("q").value.trim().toLowerCase();
  const pf = document.getElementById("phaseFilter").value;
  const ef = document.getElementById("epicFilter").value;
  const pr = document.getElementById("prioFilter").value;

  const filtered = DATA.items.filter(it => {{
    if (pf && it.phase !== pf) return false;
    if (ef && it.epic !== ef) return false;
    if (pr && it.priority !== pr) return false;
    if (q && !(it.id + " " + it.title + " " + it.module + " " + (epicMap[it.epic]?.name || "")).toLowerCase().includes(q)) return false;
    return true;
  }});

  const statsEl = document.getElementById("stats");
  const doneCnt = DATA.items.filter(i => i.status === "done").length;
  statsEl.innerHTML = [
    ["Total Features", DATA.items.length, "#e6edf3"],
    ["Done", doneCnt, "#2ea043"],
    ["In Progress", DATA.items.filter(i => i.status === "in_progress").length, "#d29922"],
    ["Next Up", DATA.items.filter(i => i.status === "next").length, "#58a6ff"],
    ["Filtered Shown", filtered.length, "#a371f7"]
  ].map(([l, n, c]) => `<div class="stat"><div class="num" style="color:${{c}}">${{n}}</div><div class="lbl">${{l}}</div></div>`).join("");

  document.getElementById("phases").innerHTML = ["Phase 0", "MVP v0.1", "v0.5", "v1.0"].map(p => {{
    const ps = DATA.items.filter(i => i.phase === p);
    const pd = ps.filter(i => i.status === "done").length;
    const pct = ps.length ? Math.round((pd / ps.length) * 100) : 0;
    return `<div class="pbox"><div style="display:flex;justify-content:space-between;font-size:13px"><b>${{p}}</b><span>${{pd}}/${{ps.length}} (${{pct}}%)</span></div><div class="bar-bg"><div class="bar-fill" style="width:${{pct}}%"></div></div></div>`;
  }}).join("");

  const board = document.getElementById("board");
  board.innerHTML = STATUSES.map(([st, label, color]) => {{
    const colItems = filtered.filter(i => i.status === st);
    const cards = colItems.map(i => `
      <div class="card">
        <div class="card-top"><span><b>${{i.id}}</b> · ${{i.epic}}</span><span>${{i.phase}}</span></div>
        <div class="card-title">${{i.title}}</div>
        <div class="tags">
          <span class="tag ${{i.priority.toLowerCase()}}">${{i.priority}}</span>
          <span class="tag">${{i.data_mode}}</span>
          <span class="tag">${{i.module}}</span>
        </div>
      </div>`).join("");
    return `<div class="col"><div class="col-hdr"><span>${{label}}</span><span class="badge" style="background:${{color}}22;color:${{color}}">${{colItems.length}}</span></div>${{cards || '<div class="sub">Empty</div>'}}</div>`;
  }}).join("");
}}

["q", "phaseFilter", "epicFilter", "prioFilter"].forEach(id => document.getElementById(id).addEventListener("input", render));
render();
</script>
</body>
</html>
"""


@click.group()
def cli() -> None:
    """Kermion structured roadmap & task tracker."""


@cli.command()
def stats() -> None:
    """Show overall completion stats by phase and status."""
    data = load_backlog()
    items = data["items"]
    counts = Counter(i["status"] for i in items)
    click.echo(f"=== {data['project']} ({len(items)} tracked features) ===")
    for st in STATUS_ORDER:
        click.echo(f"  {STATUS_LABELS[st]:<16}: {counts[st]}")
    click.echo("\nBy Phase:")
    for phase in ("Phase 0", "MVP v0.1", "v0.5", "v1.0"):
        p_items = [i for i in items if i["phase"] == phase]
        p_done = sum(1 for i in p_items if i["status"] == "done")
        click.echo(f"  {phase:<10}: {p_done}/{len(p_items)} done")


@cli.command("set")
@click.argument("item_id")
@click.argument("new_status", type=click.Choice(STATUS_ORDER))
def set_status(item_id: str, new_status: str) -> None:
    """Update status of a tracked item (e.g., `tracker.py set CF-022 done`) and re-render boards."""
    data = load_backlog()
    target = item_id.upper()
    for it in data["items"]:
        if it["id"].upper() == target:
            old = it["status"]
            it["status"] = new_status
            save_backlog(data)
            _write_views(data)
            click.echo(f"Updated {target}: {old} -> {new_status} (re-rendered dashboard.html & BOARD.md)")
            return
    click.echo(f"Item {target} not found.", err=True)
    sys.exit(1)


@cli.command()
@click.option("--epic", required=True)
@click.option("--title", required=True)
@click.option("--phase", default="MVP v0.1")
@click.option("--status", type=click.Choice(STATUS_ORDER), default="idea")
@click.option("--priority", type=click.Choice(["P0", "P1", "P2", "P3"]), default="P2")
@click.option("--data-mode", default="Local")
@click.option("--module", default="TBD")
def add(epic: str, title: str, phase: str, status: str, priority: str, data_mode: str, module: str) -> None:
    """Add a new feature/idea into backlog.json and re-render boards."""
    data = load_backlog()
    nums = [int(i["id"].split("-")[1]) for i in data["items"] if i["id"].startswith("CF-")]
    next_id = f"CF-{max(nums, default=0) + 1:03d}"
    data["items"].append(
        {
            "id": next_id,
            "epic": epic.upper(),
            "title": title,
            "phase": phase,
            "status": status,
            "priority": priority,
            "data_mode": data_mode,
            "module": module,
        }
    )
    save_backlog(data)
    _write_views(data)
    click.echo(f"Added {next_id}: {title}")


@cli.command()
def render() -> None:
    """Regenerate roadmap/dashboard.html and roadmap/BOARD.md from backlog.json."""
    data = load_backlog()
    _write_views(data)
    click.echo(f"Rendered {DASHBOARD_HTML_PATH.name} and {BOARD_MD_PATH.name}")


@cli.command("export-github-issues")
def export_github_issues() -> None:
    """Export open items as GitHub Issues JSON ready for bulk import."""
    data = load_backlog()
    epics = {e["id"]: e["name"] for e in data["epics"]}
    issues = []
    for it in data["items"]:
        if it["status"] == "done":
            continue
        issues.append(
            {
                "title": f"[{it['id']}] {it['title']}",
                "labels": [it["phase"], it["priority"], it["epic"], it["status"]],
                "body": (
                    f"**Epic:** {it['epic']} — {epics.get(it['epic'], '')}\n"
                    f"**Phase:** {it['phase']}\n"
                    f"**Priority:** {it['priority']}\n"
                    f"**Data Mode:** {it['data_mode']}\n"
                    f"**Target Module:** `{it['module']}`\n"
                ),
            }
        )
    GH_EXPORT_PATH.write_text(json.dumps(issues, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    click.echo(f"Exported {len(issues)} open issues to {GH_EXPORT_PATH}")


def _write_views(data: dict[str, Any]) -> None:
    DASHBOARD_HTML_PATH.write_text(render_dashboard_html(data), encoding="utf-8")
    BOARD_MD_PATH.write_text(render_board_markdown(data), encoding="utf-8")


if __name__ == "__main__":
    cli()
