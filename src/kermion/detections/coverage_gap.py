"""3D Threat-Informed Coverage Gap Mapping (DeTT&CT + MITRE ATT&CK v18 + Summiting the Pyramid STP).

Exposes the "Green Heatmap Fallacy" by evaluating an organization's existing detection rules
against an investigated threat actor across 3 orthogonal dimensions:
  1. **Visibility Gap** (DeTT&CT telemetry coverage: is the required log source even collected?)
  2. **Existence Gap** (does ANY detection rule map to the observed ATT&CK technique?)
  3. **Robustness Gap (MITRE CTID Summiting the Pyramid — STP Levels 1..5)**:
     - Level 1: Ephemeral IOC (hash/IP/domain) — trivial for attacker to bypass
     - Level 2: Exact filename / single CLI flag (e.g., `powershell.exe -enc`)
     - Level 3: Multi-artifact process/network correlation
     - Level 4: Invariant API / script-block / parent-child behavior
     - Level 5: Deep OS/kernel/protocol invariant
  Plus mapped **MITRE D3FEND** architectural countermeasures.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

from ..models import EntityType
from ..storage import DualGraphStore


TTP_LOGSOURCE_REQUIREMENTS: dict[str, dict[str, Any]] = {
    "T1059.001": {
        "name": "Command and Scripting Interpreter: PowerShell",
        "required_telemetry": ["windows_powershell_4104", "sysmon_eid_1"],
        "d3fend": ["D3-PSA (Process Spawn Analysis)", "D3-EAL (Executable Allowlisting)"],
    },
    "T1566.002": {
        "name": "Phishing: Spearphishing Link",
        "required_telemetry": ["dns_query", "web_proxy", "email_gateway"],
        "d3fend": ["D3-DNSTA (DNS Traffic Analysis)", "D3-URA (URL Analysis)"],
    },
    "T1027.006": {
        "name": "Obfuscated Files or Information: HTML Smuggling",
        "required_telemetry": ["web_proxy", "edr_file_creation"],
        "d3fend": ["D3-FA (File Analysis)", "D3-CS (Content Filtering)"],
    },
    "T1204.004": {
        "name": "User Execution: Malicious Copy and Paste (ClickFix)",
        "required_telemetry": ["sysmon_eid_1", "windows_process_4688"],
        "d3fend": ["D3-PSA (Process Spawn Analysis)", "D3-EAL (Executable Allowlisting)"],
    },
    "T1555.003": {
        "name": "Credentials from Password Stores: Credentials from Web Browsers",
        "required_telemetry": ["edr_file_access", "sysmon_eid_10"],
        "d3fend": ["D3-PFA (Process File Access Analysis)", "D3-KM (Credential Hardening)"],
    },
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "required_telemetry": ["dns_query", "network_tls_ja4", "web_proxy"],
        "d3fend": ["D3-NTA (Network Traffic Analysis)", "D3-OTF (Outbound Traffic Filtering)"],
    },
}

ATTACK_TAG_RE = re.compile(r"attack\.(t1\d{3}(?:\.\d{3})?)", re.I)


@dataclass
class ExistingRuleMetadata:
    rule_id: str
    title: str
    mapped_ttps: list[str]
    stp_level: int  # 1..5 (Summiting the Pyramid Robustness Tier)
    reason: str


@dataclass
class TechniqueGapRow:
    technique_id: str
    technique_name: str
    visibility_gap: list[str]  # missing telemetry sources
    existence_gap: bool
    highest_stp_level: int     # 0 if missing, 1..5 otherwise
    robustness_verdict: str    # BLIND | UNCOVERED | BRITTLE_GREEN_HEATMAP | RESILIENT
    matched_rules: list[str] = field(default_factory=list)
    d3fend_countermeasures: list[str] = field(default_factory=list)


@dataclass
class CoverageGapReport:
    investigation_id: str
    observed_ttp_count: int
    resilient_count: int
    brittle_count: int
    uncovered_count: int
    rows: list[TechniqueGapRow] = field(default_factory=list)

    def to_markdown(self) -> str:
        lines = [
            f"## 3D Threat-Informed Coverage Gap Map (`{self.investigation_id[:8]}`)",
            f"**Summary:** `{self.resilient_count}` Resilient (STP ≥ 4) · `{self.brittle_count}` Brittle Green-Heatmap (STP 1–3) · `{self.uncovered_count}` Uncovered / Blind",
            "",
            "| ATT&CK ID | Technique | Missing Telemetry (Visibility) | Max STP Tier | Verdict | D3FEND Countermeasures |",
            "| :--- | :--- | :--- | :---: | :--- | :--- |",
        ]
        for r in self.rows:
            vis = ", ".join(f"`{v}`" for v in r.visibility_gap) or "OK"
            d3 = "; ".join(r.d3fend_countermeasures[:2]) or "—"
            lines.append(
                f"| `{r.technique_id}` | {r.technique_name} | {vis} | `{r.highest_stp_level}/5` | **{r.robustness_verdict}** | {d3} |"
            )
        return "\n".join(lines) + "\n"


def estimate_rule_stp_level(rule_text: str) -> tuple[int, str]:
    """Heuristically score a detection rule on MITRE Summiting the Pyramid (Levels 1-5)."""
    low = rule_text.lower()
    if any(k in low for k in ("scriptblocktext", "amsi", "calltrace", "grantedaccess", "parentimage", "ja4")):
        return 4, "Matches invariant behavioral / API / parent-child telemetry (STP Level 4)."
    if "condition:" in low and (" and " in low or "1 of " in low):
        if any(k in low for k in ("commandline", "image", "targetfilename")):
            return 3, "Correlates multiple process/host artifacts (STP Level 3)."
    if any(k in low for k in ("-enc", "powershell.exe", "cmd.exe", "query|endswith")):
        return 2, "Matches single CLI flag or domain pattern easily evaded by actor (STP Level 2)."
    return 1, "Matches static IOC hash/IP only (STP Level 1 — trivial evasion)."


def index_existing_detection_rules(rules_dir: str | Path) -> list[ExistingRuleMetadata]:
    """Scan an organization's Detection-as-Code repo for ATT&CK mappings and STP robustness."""
    out: list[ExistingRuleMetadata] = []
    for p in sorted(Path(rules_dir).rglob("*")):
        if not p.is_file() or p.suffix.lower() not in (".yml", ".yaml", ".yar", ".kql", ".spl"):
            continue
        text = p.read_text(encoding="utf-8", errors="ignore")
        ttps = sorted({m.upper() for m in ATTACK_TAG_RE.findall(text)})
        # Also catch bare T1xxx.xxx mentions
        ttps = sorted(set(ttps) | {m.upper() for m in re.findall(r"\bT1\d{3}(?:\.\d{3})?\b", text)})
        title_m = re.search(r"^title:\s*(.+)$", text, re.M)
        title = title_m.group(1).strip() if title_m else p.name
        stp, reason = estimate_rule_stp_level(text)
        out.append(ExistingRuleMetadata(rule_id=p.name, title=title, mapped_ttps=ttps, stp_level=stp, reason=reason))
    return out


def compute_3d_coverage_gaps(
    store: DualGraphStore,
    investigation_id: str,
    existing_rules: list[ExistingRuleMetadata],
    available_telemetry: set[str] | None = None,
) -> CoverageGapReport:
    """Compute Visibility × Existence × STP Robustness gaps for all observed actor TTPs."""
    entities = store.get_investigation_entities(investigation_id)
    ttps = sorted({e.canonical_value.upper() for e in entities if e.entity_type == EntityType.ATTACK_PATTERN})
    telemetry = {t.lower() for t in (available_telemetry or set())}

    rows: list[TechniqueGapRow] = []
    resilient = brittle = uncovered = 0

    for tid in ttps:
        meta = TTP_LOGSOURCE_REQUIREMENTS.get(
            tid,
            {"name": tid, "required_telemetry": ["edr_process_events"], "d3fend": ["D3-PSA (Process Analysis)"]},
        )
        req_tel = [t for t in meta["required_telemetry"]]
        missing_tel = [t for t in req_tel if telemetry and t.lower() not in telemetry]

        matched = [r for r in existing_rules if tid in r.mapped_ttps]
        max_stp = max((r.stp_level for r in matched), default=0)

        if missing_tel and not matched:
            verdict = "BLIND"
            uncovered += 1
        elif not matched:
            verdict = "UNCOVERED"
            uncovered += 1
        elif max_stp < 4:
            verdict = "BRITTLE_GREEN_HEATMAP"
            brittle += 1
        else:
            verdict = "RESILIENT"
            resilient += 1

        rows.append(
            TechniqueGapRow(
                technique_id=tid,
                technique_name=meta["name"],
                visibility_gap=missing_tel,
                existence_gap=(len(matched) == 0),
                highest_stp_level=max_stp,
                robustness_verdict=verdict,
                matched_rules=[f"{r.title} (STP {r.stp_level})" for r in matched],
                d3fend_countermeasures=list(meta["d3fend"]),
            )
        )

    return CoverageGapReport(
        investigation_id=investigation_id,
        observed_ttp_count=len(ttps),
        resilient_count=resilient,
        brittle_count=brittle,
        uncovered_count=uncovered,
        rows=rows,
    )
