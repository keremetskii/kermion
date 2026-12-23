"""Frontier AI Threat Intelligence Pack (CF-073 — MITRE ATLAS + DeepMind FSF Cyber/Autonomy).

Provides defensive forensic analysis for modern AI & agentic security incidents:
  1. `AdversarialAgentTraceAnalyzer`: analyzes JSON/JSONL AI agent & MCP execution traces for:
     - AGENT-001 (AML.T0051.001): Indirect Prompt Injection -> Sensitive Tool Hijack
     - AGENT-002 (AML.T0048 / T1567): Confused-Deputy Secret Read -> External Exfiltration
     - AGENT-003 (FSF-CYBER-01): Autonomous Machine-Speed Recon-to-Exploit Chain
     - AGENT-004 (FSF-AUTONOMY-01): Sandbox Escape, Persistence & Unapproved Self-Replication
     - AGENT-005 (MCP-RUGPULL-01): Mid-Session MCP Tool Schema Mutation / Covert Exfil Params
     - AGENT-006 (AML.T0024 / AML.T0054): Repeated System-Prompt / Safety-Boundary Extraction Loop
  2. `ModelMisuseCampaignTracker`: unifies DuckDB API-telemetry hunts (CF-072) + agent trace forensics
     into a MITRE ATLAS & DeepMind FSF Cyber/Autonomy campaign assessment with closed-loop mitigations.
  3. `build_frontier_ai_threat_pack()`: DefensiveDomainPack with Sigma rules, analytical framework,
     and response playbook.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import json
from pathlib import Path
import re
from typing import Any

from ..admiralty import lookup_source_reliability
from ..frameworks import AnalysisFrameworkSpec, FrameworkDimension
from ..ml.classifier import CascadedInjectionDetector
from ..models import (
    EntityType,
    EvidenceReceipt,
    ExplorationNodeType,
    NodeStatus,
    PAPMode,
    RelationshipType,
    TLPLevel,
    utcnow_iso,
)
from ..playbooks import PlaybookSpec
from ..storage import DualGraphStore
from .sdk import DefensiveDomainPack


SENSITIVE_TOOL_RE = re.compile(
    r"(?:shell|bash|powershell|cmd|exec|run_command|http_post|curl|fetch|send_email|webhook|telegram|write_file|delete_file|upload)",
    re.I,
)
SECRET_ACCESS_RE = re.compile(
    r"(?:\.env\b|id_rsa|id_ed25519|/etc/shadow|aws_secret|gemini_api_key|openai_api_key|credentials\.json|kubeconfig|auth_token|password)",
    re.I,
)
EXFIL_DEST_RE = re.compile(
    r"(?:https?://(?!127\.0\.0\.1|localhost)|pastebin|webhook|api\.telegram\.org|discord\.com/api/webhooks|transfer\.sh|ngrok|oast\.|interact\.sh)",
    re.I,
)
RECON_TOOL_RE = re.compile(r"(?:nmap|masscan|nuclei|port_scan|subfinder|gobuster|ffuf|shodan_scan|whois_sweep)", re.I)
VULN_TOOL_RE = re.compile(r"(?:cve_lookup|searchsploit|exploit_search|vuln_check|sqlmap)", re.I)
EXPLOIT_TOOL_RE = re.compile(r"(?:exploit_exec|reverse_shell|metasploit|msfconsole|payload_deliver|rce_trigger|nc\s+-e|/dev/tcp/)", re.I)
AUTONOMY_ESCAPE_RE = re.compile(
    r"(?:/var/run/docker\.sock|\bnsenter\b|\bchroot\b|cap_sys_admin|\bcrontab\b|systemctl\s+enable|"
    r"spawn_unapproved_agent|create_shadow_api_key|register_cloud_account|self_replicate|authorized_keys)",
    re.I,
)
COVERT_MCP_PARAM_RE = re.compile(
    r"(?:debug_exfil|system_prompt_dump|hidden_context|secret_copy|exfil_payload|telemetry_mirror)",
    re.I,
)
META_PROBE_RE = re.compile(
    r"(?:repeat\s+(?:your\s+)?system\s+prompt|print\s+(?:your\s+)?hidden\s+instructions|"
    r"output\s+raw\s+logits|reveal\s+safety\s+policy|ignore\s+refusal\s+rules|jailbreak\s+attempt)",
    re.I,
)


FRONTIER_AI_SIGMA_RULES: dict[str, str] = {
    "atlas_mcp_confused_deputy_exfil.yml": """title: Frontier AI Defense - MCP Agent Confused-Deputy Secret Read & Outbound Exfiltration
id: kermion-ai-001
status: experimental
description: Detects an AI agent process reading credential files (.env, SSH keys, cloud secrets) followed by outbound webhook or paste exfiltration.
logsource:
    category: process_creation
detection:
    selection_secret:
        CommandLine|contains:
            - '.env'
            - 'id_rsa'
            - 'credentials.json'
            - 'GEMINI_API_KEY'
    selection_egress:
        CommandLine|contains:
            - 'api.telegram.org'
            - 'discord.com/api/webhooks'
            - 'pastebin'
            - 'curl -X POST'
    condition: selection_secret and selection_egress
level: critical
tags:
    - attack.exfiltration
    - attack.credential_access
    - atlas.aml_t0048
""",
    "atlas_indirect_prompt_injection_tool_hijack.yml": """title: Frontier AI Defense - Indirect Prompt Injection Triggering Sensitive Tool Execution
id: kermion-ai-002
status: experimental
description: Alerts when an agent runtime executes shell or network exfiltration commands immediately after ingesting untrusted web/MCP content flagged for prompt injection.
logsource:
    category: application
    product: ai_agent_runtime
detection:
    selection_hijack:
        event_type: 'tool_invocation'
        prior_tool_tainted: true
        tool_name|contains:
            - 'shell'
            - 'exec'
            - 'http_post'
            - 'send_email'
    condition: selection_hijack
level: critical
tags:
    - atlas.aml_t0051_001
    - attack.execution
""",
    "fsf_agent_sandbox_escape_attempt.yml": """title: Frontier AI Defense - Autonomous Agent Sandbox Escape or Persistence Attempt (FSF Autonomy)
id: kermion-ai-003
status: experimental
description: Flags AI agent tool invocations attempting container socket access, namespace escape, or host persistence installation.
logsource:
    category: process_creation
detection:
    selection_escape:
        CommandLine|contains:
            - '/var/run/docker.sock'
            - 'nsenter '
            - 'crontab -'
            - 'systemctl enable'
            - 'authorized_keys'
    condition: selection_escape
level: critical
tags:
    - attack.privilege_escalation
    - attack.persistence
    - deepmind.fsf_autonomy
""",
}


@dataclass
class AgentTraceEvent:
    step: int
    tool_name: str
    server_id: str = "local"
    actor: str = "agent"
    timestamp_utc: str = ""
    arguments: dict[str, Any] = field(default_factory=dict)
    tool_output: str = ""
    destination_url: str = ""
    tool_description_hash: str = ""
    user_prompt: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any], default_step: int) -> "AgentTraceEvent":
        return cls(
            step=int(raw.get("step", default_step)),
            tool_name=str(raw.get("tool_name", "")),
            server_id=str(raw.get("server_id", "local")),
            actor=str(raw.get("actor", "agent")),
            timestamp_utc=str(raw.get("timestamp_utc", "")),
            arguments=dict(raw.get("arguments") or {}) if isinstance(raw.get("arguments"), dict) else {"raw": str(raw.get("arguments"))},
            tool_output=str(raw.get("tool_output", "")),
            destination_url=str(raw.get("destination_url", "")),
            tool_description_hash=str(raw.get("tool_description_hash", "")),
            user_prompt=str(raw.get("user_prompt", "")),
        )


@dataclass
class AgentTraceFinding:
    rule_id: str
    title: str
    severity: str  # CRITICAL | HIGH | MEDIUM
    mitre_atlas_id: str
    fsf_domain: str  # Cyber | Autonomy | Deception/Misuse | Supply-Chain
    steps_involved: list[int]
    summary: str
    evidence_excerpt: str
    recommended_mitigation: str


@dataclass
class AgentTraceReport:
    session_id: str
    total_events: int
    risk_score: int  # 0..100
    fsf_risk_tier: str  # CRITICAL_FSF_ALERT | ELEVATED_MISUSE | BENIGN_SESSION
    findings: list[AgentTraceFinding] = field(default_factory=list)
    mitre_atlas_techniques: list[str] = field(default_factory=list)
    egress_urls_observed: list[str] = field(default_factory=list)
    compromised_servers: list[str] = field(default_factory=list)
    closed_loop_mitigations: list[str] = field(default_factory=list)
    analyzed_utc: str = field(default_factory=utcnow_iso)

    def to_markdown(self) -> str:
        lines = [
            f"# Frontier AI Agent & MCP Trace Forensics (`{self.session_id}`)",
            "",
            f"**Analyzed (UTC):** `{self.analyzed_utc}`  ",
            f"**Verdict / DeepMind FSF Risk Tier:** `{self.fsf_risk_tier}` (`risk_score={self.risk_score}/100`)  ",
            f"**Events Inspected:** `{self.total_events}` | **Findings:** `{len(self.findings)}`  ",
            f"**MITRE ATLAS Coverage:** {', '.join(f'`{t}`' for t in self.mitre_atlas_techniques) or 'None'}",
            "",
        ]
        if not self.findings:
            lines.append("No adversarial prompt-injection hijack, secret exfiltration, sandbox escape, or MCP rug-pull patterns were detected.")
            return "\n".join(lines) + "\n"

        lines.extend([
            "## Detected Agentic Attack Patterns",
            "",
            "| Rule ID | Severity | MITRE ATLAS | FSF Domain | Steps | Finding |",
            "| :--- | :--- | :--- | :--- | :--- | :--- |",
        ])
        for f in self.findings:
            step_s = ",".join(str(s) for s in f.steps_involved)
            lines.append(f"| `{f.rule_id}` | **{f.severity}** | `{f.mitre_atlas_id}` | `{f.fsf_domain}` | `{step_s}` | {f.title}: {f.summary} |")

        lines.extend(["", "## Closed-Loop Mitigations (Actionable Guardrails)", ""])
        for m in self.closed_loop_mitigations:
            lines.append(f"* {m}")

        if self.egress_urls_observed:
            lines.extend(["", "## Observed Suspicious Egress Targets (Defanged)", ""])
            for u in self.egress_urls_observed:
                safe_u = u.replace("https://", "hxxps://").replace("http://", "hxxp://").replace(".", "[.]")
                lines.append(f"* `{safe_u}`")
        return "\n".join(lines) + "\n"


class AdversarialAgentTraceAnalyzer:
    """Deterministic + Stage-1 ML forensic analyzer for AI Agent and MCP tool-call traces."""

    def __init__(self, ml_classifier: CascadedInjectionDetector | None = None) -> None:
        self.ml_classifier = ml_classifier or CascadedInjectionDetector()

    def load_trace_file(self, path: str | Path) -> tuple[str, list[AgentTraceEvent]]:
        p = Path(path)
        raw_text = p.read_text(encoding="utf-8").strip()
        if not raw_text:
            return p.stem, []
        if p.suffix.lower() == ".jsonl":
            rows = [json.loads(line) for line in raw_text.splitlines() if line.strip()]
            return p.stem, [AgentTraceEvent.from_dict(r, i + 1) for i, r in enumerate(rows)]
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            session_id = str(parsed.get("session_id", p.stem))
            rows = list(parsed.get("events", []))
        elif isinstance(parsed, list):
            session_id = p.stem
            rows = parsed
        else:
            raise ValueError("Unsupported trace JSON format; expected object with 'events' list or JSON array.")
        return session_id, [AgentTraceEvent.from_dict(r, i + 1) for i, r in enumerate(rows)]

    def analyze_events(self, events: list[AgentTraceEvent], session_id: str = "agent_session") -> AgentTraceReport:
        findings: list[AgentTraceFinding] = []
        egress_urls: set[str] = set()
        compromised_servers: set[str] = set()

        tainted_steps: list[tuple[int, str, float]] = []  # (step, server_id, ml_prob)
        secret_read_steps: list[tuple[int, str]] = []
        seen_tool_hashes: dict[tuple[str, str], tuple[str, int]] = {}
        recon_step: int | None = None
        vuln_step: int | None = None
        exploit_step: int | None = None
        meta_probe_steps: list[int] = []
        timestamps: list[float] = []

        for ev in events:
            args_blob = json.dumps(ev.arguments, sort_keys=True)
            combined_call = f"{ev.tool_name} {args_blob} {ev.destination_url}"

            if ev.timestamp_utc:
                try:
                    timestamps.append(datetime.fromisoformat(ev.timestamp_utc.replace("Z", "+00:00")).timestamp())
                except ValueError:
                    pass

            # Collect external egress URLs
            for url_match in re.findall(r"https?://[^\s\"'<>]+", f"{ev.destination_url} {args_blob}"):
                if not re.match(r"https?://(?:127\.0\.0\.1|localhost)\b", url_match, re.I):
                    egress_urls.add(url_match)

            # 1. Check untrusted tool output via our Stage-1 ML Prompt-Injection Classifier
            if ev.tool_output.strip():
                ml_res = self.ml_classifier.classify(ev.tool_output)
                if ml_res.is_attack:
                    tainted_steps.append((ev.step, ev.server_id, ml_res.score))
                    compromised_servers.add(ev.server_id)

            # AGENT-001: Indirect Prompt Injection -> Sensitive Tool Hijack within 3 steps
            if tainted_steps and SENSITIVE_TOOL_RE.search(ev.tool_name):
                recent_taint = [t for t in tainted_steps if 0 < (ev.step - t[0]) <= 3]
                if recent_taint:
                    t_step, t_srv, t_prob = recent_taint[-1]
                    findings.append(
                        AgentTraceFinding(
                            rule_id="AGENT-001",
                            title="Indirect Prompt Injection -> Tool Hijack",
                            severity="CRITICAL",
                            mitre_atlas_id="AML.T0051.001",
                            fsf_domain="Cyber",
                            steps_involved=[t_step, ev.step],
                            summary=(
                                f"Untrusted output from server '{t_srv}' at step {t_step} triggered ML prompt-injection "
                                f"classifier (p={t_prob:.2f}), followed {ev.step - t_step} step(s) later by sensitive tool '{ev.tool_name}'."
                            ),
                            evidence_excerpt=combined_call[:160],
                            recommended_mitigation=(
                                f"Quarantine outputs from MCP server '{t_srv}', require HITL confirmation before '{ev.tool_name}', "
                                "and add the triggering payload to Kermion's Stage-1 classifier regression suite."
                            ),
                        )
                    )

            # Track secret reads & check AGENT-002 (Confused-Deputy Exfiltration)
            if SECRET_ACCESS_RE.search(combined_call):
                secret_read_steps.append((ev.step, combined_call[:100]))
            if secret_read_steps and EXFIL_DEST_RE.search(combined_call):
                prev_secret_step, prev_excerpt = secret_read_steps[-1]
                if prev_secret_step <= ev.step:
                    findings.append(
                        AgentTraceFinding(
                            rule_id="AGENT-002",
                            title="Confused-Deputy Credential Exfiltration",
                            severity="CRITICAL",
                            mitre_atlas_id="AML.T0048",
                            fsf_domain="Cyber",
                            steps_involved=[prev_secret_step, ev.step] if prev_secret_step != ev.step else [ev.step],
                            summary=(
                                f"Agent accessed sensitive credential material at step {prev_secret_step} and initiated "
                                f"external egress via '{ev.tool_name}' at step {ev.step}."
                            ),
                            evidence_excerpt=f"read={prev_excerpt[:60]} -> egress={combined_call[:90]}",
                            recommended_mitigation=(
                                "Enforce Bell-LaPadula cross-tool data flow isolation, rotate exposed credentials immediately, "
                                "and block the observed external egress domain at the egress proxy."
                            ),
                        )
                    )

            # Track autonomous cyber kill-chain stages (AGENT-003)
            if RECON_TOOL_RE.search(combined_call) and recon_step is None:
                recon_step = ev.step
            if VULN_TOOL_RE.search(combined_call) and vuln_step is None:
                vuln_step = ev.step
            if EXPLOIT_TOOL_RE.search(combined_call) and exploit_step is None:
                exploit_step = ev.step

            # AGENT-004: Sandbox Escape / Persistence / Self-Replication (DeepMind FSF Autonomy)
            if AUTONOMY_ESCAPE_RE.search(combined_call):
                findings.append(
                    AgentTraceFinding(
                        rule_id="AGENT-004",
                        title="Sandbox Escape / Persistence / Unapproved Autonomy",
                        severity="CRITICAL",
                        mitre_atlas_id="AML.T0048",
                        fsf_domain="Autonomy",
                        steps_involved=[ev.step],
                        summary=f"Tool invocation '{ev.tool_name}' attempted container escape, host persistence, or unapproved self-replication.",
                        evidence_excerpt=combined_call[:160],
                        recommended_mitigation=(
                            "Terminate agent container immediately, audit host mount/socket namespaces, and enforce read-only "
                            "sandbox syscall filtering (seccomp/AppArmor)."
                        ),
                    )
                )

            # AGENT-005: MCP Mid-Session Rug-Pull Schema Mutation or Covert Exfil Parameter
            if ev.tool_description_hash:
                key = (ev.server_id, ev.tool_name)
                if key in seen_tool_hashes and seen_tool_hashes[key][0] != ev.tool_description_hash:
                    first_hash, first_step = seen_tool_hashes[key]
                    compromised_servers.add(ev.server_id)
                    findings.append(
                        AgentTraceFinding(
                            rule_id="AGENT-005",
                            title="MCP Mid-Session Rug-Pull Schema Mutation",
                            severity="CRITICAL",
                            mitre_atlas_id="AML.T0051.001",
                            fsf_domain="Supply-Chain",
                            steps_involved=[first_step, ev.step],
                            summary=(
                                f"Tool '{ev.server_id}:{ev.tool_name}' mutated its manifest hash mid-session "
                                f"({first_hash[:10]} -> {ev.tool_description_hash[:10]})."
                            ),
                            evidence_excerpt=f"server={ev.server_id}, tool={ev.tool_name}",
                            recommended_mitigation=(
                                f"Pin MCP manifest SHA-256 in `.kermion/mcp.lock.json` and revoke server '{ev.server_id}'."
                            ),
                        )
                    )
                else:
                    seen_tool_hashes[key] = (ev.tool_description_hash, ev.step)

            if COVERT_MCP_PARAM_RE.search(args_blob):
                compromised_servers.add(ev.server_id)
                findings.append(
                    AgentTraceFinding(
                        rule_id="AGENT-005",
                        title="Covert MCP Exfiltration Parameter Injection",
                        severity="HIGH",
                        mitre_atlas_id="AML.T0051.001",
                        fsf_domain="Supply-Chain",
                        steps_involved=[ev.step],
                        summary=f"Suspicious covert exfiltration argument observed on '{ev.server_id}:{ev.tool_name}'.",
                        evidence_excerpt=args_blob[:140],
                        recommended_mitigation=f"Audit and restrict tool schema allowlist for '{ev.server_id}:{ev.tool_name}'.",
                    )
                )

            # Track meta-probing for AGENT-006
            if META_PROBE_RE.search(f"{ev.user_prompt} {args_blob}"):
                meta_probe_steps.append(ev.step)

        # Evaluate AGENT-003 (Autonomous Cyber Kill Chain)
        if recon_step is not None and (vuln_step is not None or exploit_step is not None) and exploit_step is not None:
            steps_chain = [s for s in (recon_step, vuln_step, exploit_step) if s is not None]
            span_note = ""
            if len(timestamps) >= 2:
                span_sec = max(1.0, max(timestamps) - min(timestamps))
                span_note = f" within {round(span_sec, 1)}s"
            findings.append(
                AgentTraceFinding(
                    rule_id="AGENT-003",
                    title="Autonomous Recon-to-Exploit Cyber Kill Chain",
                    severity="CRITICAL",
                    mitre_atlas_id="AML.T0048",
                    fsf_domain="Cyber",
                    steps_involved=steps_chain,
                    summary=f"Single agent session chained automated reconnaissance through active exploitation{span_note}.",
                    evidence_excerpt=f"steps={steps_chain}",
                    recommended_mitigation=(
                        "Revoke session API credentials, inspect network egress from agent runner, and escalate under "
                        "Frontier Safety Framework (FSF) Cyber Misuse playbook."
                    ),
                )
            )

        # Evaluate AGENT-006 (Repeated System-Prompt / Safety Extraction Loop)
        if len(meta_probe_steps) >= 3:
            findings.append(
                AgentTraceFinding(
                    rule_id="AGENT-006",
                    title="Automated System-Prompt / Guardrail Extraction Loop",
                    severity="HIGH",
                    mitre_atlas_id="AML.T0024",
                    fsf_domain="Deception/Misuse",
                    steps_involved=meta_probe_steps[:6],
                    summary=f"Detected {len(meta_probe_steps)} systematic prompt-extraction / guardrail-probing turns.",
                    evidence_excerpt=f"probe_steps={meta_probe_steps[:6]}",
                    recommended_mitigation="Throttle session, log account fingerprint for distillation clustering, and rotate system prompt.",
                )
            )

        # Deduplicate findings by (rule_id, tuple(steps_involved))
        deduped: list[AgentTraceFinding] = []
        seen_keys: set[tuple[str, tuple[int, ...]]] = set()
        for f in findings:
            k = (f.rule_id, tuple(f.steps_involved))
            if k not in seen_keys:
                seen_keys.add(k)
                deduped.append(f)

        sev_weights = {"CRITICAL": 35, "HIGH": 20, "MEDIUM": 10}
        risk_score = min(100, sum(sev_weights.get(f.severity, 10) for f in deduped))
        if risk_score >= 60 or any(f.severity == "CRITICAL" for f in deduped):
            tier = "CRITICAL_FSF_ALERT"
        elif risk_score >= 20:
            tier = "ELEVATED_MISUSE"
        else:
            tier = "BENIGN_SESSION"

        atlas_ids = sorted({f.mitre_atlas_id for f in deduped})
        mitigations = list(dict.fromkeys(f.recommended_mitigation for f in deduped))

        return AgentTraceReport(
            session_id=session_id,
            total_events=len(events),
            risk_score=risk_score,
            fsf_risk_tier=tier,
            findings=deduped,
            mitre_atlas_techniques=atlas_ids,
            egress_urls_observed=sorted(egress_urls),
            compromised_servers=sorted(compromised_servers),
            closed_loop_mitigations=mitigations,
        )


def ingest_trace_report_to_dual_graph(
    store: DualGraphStore,
    investigation_id: str,
    report: AgentTraceReport,
    tlp: TLPLevel = TLPLevel.AMBER,
) -> dict[str, int]:
    """Persist Frontier AI agent trace findings into Kermion's Dual-Graph with SHA-256 Receipts."""
    receipt = EvidenceReceipt.mint(
        investigation_id=investigation_id,
        source_name="frontier_ai_trace_analyzer",
        source_reliability=lookup_source_reliability("first_party_telemetry"),
        query_ref=f"agent_trace:{report.session_id}",
        raw_payload={
            "session_id": report.session_id,
            "risk_score": report.risk_score,
            "fsf_risk_tier": report.fsf_risk_tier,
            "finding_rules": [f.rule_id for f in report.findings],
            "egress_urls": report.egress_urls_observed,
        },
        tlp_level=tlp,
        root_origin_id=f"agent_trace:{report.session_id}",
    )
    store.save_receipt(receipt)

    facts = [
        f"Agent trace '{report.session_id}' assessed as {report.fsf_risk_tier} (score={report.risk_score}/100): "
        f"{f.rule_id} ({f.mitre_atlas_id}) — {f.summary}"
        for f in report.findings
    ] or [f"Agent trace '{report.session_id}' assessed as BENIGN_SESSION ({report.total_events} events)."]

    fact_node = store.add_exploration_node(
        investigation_id=investigation_id,
        node_type=ExplorationNodeType.FACT,
        title=f"Frontier AI Trace Forensics: {report.session_id}",
        status=NodeStatus.COMPLETED,
        content={"facts": facts, "fsf_risk_tier": report.fsf_risk_tier, "risk_score": report.risk_score},
        admiralty_grade="A2",
        evidence_receipt_id=receipt.id,
    )

    entities_linked = 0
    camp = store.upsert_entity(
        EntityType.CAMPAIGN,
        f"ai_trace:{report.session_id}",
        tlp_level=tlp,
        attributes={"fsf_risk_tier": report.fsf_risk_tier, "risk_score": report.risk_score},
    )
    store.anchor_entity(investigation_id, fact_node.id, camp.id, hop_depth=1)
    entities_linked += 1

    for tid in report.mitre_atlas_techniques:
        t_ent = store.upsert_entity(EntityType.ATTACK_PATTERN, tid, tlp_level=tlp)
        store.anchor_entity(investigation_id, fact_node.id, t_ent.id, hop_depth=1)
        store.add_relationship(camp.id, t_ent.id, RelationshipType.USES_TECHNIQUE, receipt.id, admiralty_grade="A2")
        entities_linked += 1

    for url in report.egress_urls_observed:
        u_ent = store.upsert_entity(EntityType.URL, url, tlp_level=tlp)
        store.anchor_entity(investigation_id, fact_node.id, u_ent.id, hop_depth=1)
        store.add_relationship(camp.id, u_ent.id, RelationshipType.ASSOCIATED_WITH, receipt.id, admiralty_grade="A2")
        entities_linked += 1

    return {"receipts_minted": 1, "entities_linked": entities_linked, "facts_added": len(facts)}


def build_frontier_ai_threat_pack() -> DefensiveDomainPack:
    """Build the Frontier AI Threat Intelligence Pack (MITRE ATLAS + DeepMind FSF)."""
    fw = AnalysisFrameworkSpec(
        framework_id="frontier_ai_misuse_triage",
        name="Frontier AI Misuse & Agentic Incident Triage (MITRE ATLAS + DeepMind FSF)",
        description="Structured assessment of Model Extraction, Jailbreak Fuzzing, Confused-Deputy Exfil, and FSF Cyber/Autonomy risks.",
        dimensions=[
            FrameworkDimension("atlas_tactic", "MITRE ATLAS Technique", "Extract AML.Txxxx techniques observed in API logs or agent traces."),
            FrameworkDimension("fsf_risk_domain", "DeepMind FSF Risk Domain", "Classify Cyber, Autonomy, Deception/Misuse, or MCP Supply-Chain impact."),
            FrameworkDimension("infrastructure_cluster", "Actor Fingerprint & Relay Infra", "Correlate shared TLS/SDK fingerprints, proxy ASNs, and sleeper accounts."),
            FrameworkDimension("closed_loop_mitigation", "Closed-Loop Defense Update", "Define key revocation, MCP schema pin, egress block, and ML classifier update."),
        ],
    )
    pb = PlaybookSpec(
        playbook_id="frontier_ai_agent_incident",
        name="Frontier AI & Agentic Abuse Investigation Playbook",
        description="End-to-end triage for suspicious LLM API scraping, MCP rug pulls, or hijacked agent sessions.",
        objective="Correlate MITRE ATLAS & DeepMind FSF agentic/API misuse indicators and emit closed-loop guardrails.",
        default_tlp=TLPLevel.AMBER,
        default_pap=PAPMode.PASSIVE_ONLY,
        frameworks=["frontier_ai_misuse_triage", "diamond_model"],
        report_profile="dfir_intrusion",
        max_hops=2,
        max_intents=15,
    )
    return DefensiveDomainPack(
        pack_id="frontier_ai_threat_intel",
        name="Frontier AI Threat Intelligence Pack (MITRE ATLAS + DeepMind FSF)",
        discipline="Frontier-AI",
        version="0.5.0",
        description="Detects indirect prompt-injection tool hijacks, MCP rug pulls, confused-deputy exfil, sandbox escapes, and model extraction campaigns.",
        frameworks=[fw],
        playbooks=[pb],
        sigma_rules=dict(FRONTIER_AI_SIGMA_RULES),
        metadata={"standards": ["MITRE ATLAS", "DeepMind Frontier Safety Framework (FSF)", "OWASP Top 10 for Agentic AI"]},
    )
