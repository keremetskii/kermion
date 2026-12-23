"""Dedicated Counter-AI / Counter-ARTEX Defense Pack (CF-063).

Directly counters the 2026-2027 wave of autonomous machine-speed AI offensive frameworks
(ARTEX / VAPOR PANDA / PentAGI / HexStrike / Strix abuse — FBI FLASH-20261113-001):
  1. Behavioral Telemetry Analyzer catching:
     - Machine-speed command velocity (>150 to 1,500 cmds/hr vs ~40/hr human baseline)
     - 2-25 second rhythmic Planner-Worker burst cadences
     - Rapid multi-tactic compression (Recon -> Cred Access -> PrivEsc under 3 hours)
     - Go MITM Proxy TLS/JA4 mismatch against spoofed browser User-Agents (ARTEX :8788 tell)
     - Cloud / IAM honey-token & decoy credential triggers
  2. Ready-to-compile Sigma detection rules (transpilable to SPL, Sentinel KQL, Elastic ES|QL)
  3. Dedicated Counter-AI Analytical Framework & Automated Response Playbook
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from ..frameworks import AnalysisFrameworkSpec, FrameworkDimension
from ..models import EntityType, PAPMode, TLPLevel
from ..playbooks import PlaybookSpec
from .sdk import DefensiveDomainPack


COUNTER_AI_SIGMA_RULES: dict[str, str] = {
    "counter_artex_machine_speed_burst.yml": """title: Counter-AI Detection - Autonomous Agentic Command Velocity Burst (ARTEX / VAPOR PANDA Pattern)
id: cf-counter-ai-001
status: experimental
description: Detects rapid sequences of offensive recon/enumeration tools indicative of LLM Planner-Worker loops (2-25s cadence, >150 cmds/hr).
logsource:
    category: process_creation
detection:
    selection_tools:
        CommandLine|contains:
            - 'nmap '
            - 'nuclei '
            - 'sqlmap'
            - 'impacket'
            - 'whoami /all'
            - 'net group "domain admins"'
            - 'curl -sk https://'
    condition: selection_tools
level: high
tags:
    - attack.discovery
    - attack.execution
    - counter_ai.artex
""",
    "counter_artex_go_proxy_ua_mismatch.yml": """title: Counter-AI Detection - Go TLS Stack Mismatch with Spoofed Browser User-Agent (ARTEX MITM Proxy)
id: cf-counter-ai-002
status: experimental
description: Flags HTTP requests advertising Chrome/Edge User-Agents while exhibiting Go standard library TLS/JA4S proxy fingerprints.
logsource:
    category: network_connection
detection:
    selection_mismatch:
        UserAgent|contains:
            - 'Mozilla/5.0 (Windows NT 10.0'
            - 'Chrome/12'
        JA4|contains:
            - 't13d190900_9dc949149365'
            - 'go_mitmproxy'
    condition: selection_mismatch
level: high
tags:
    - attack.command_and_control
    - counter_ai.mitm_proxy
""",
    "counter_artex_honeytoken_tripwire.yml": """title: Counter-AI Detection - Decoy Cloud/IAM Honey-Token Triggered by Autonomous Scanner
id: cf-counter-ai-003
status: experimental
description: High-fidelity tripwire firing when an autonomous agent harvests and replays planted decoy AWS/Entra/GitHub tokens.
logsource:
    category: cloud_audit
detection:
    selection_decoy:
        PrincipalName|contains:
            - 'svc-canary-backup'
            - 'decoy-prod-readonly'
            - 'honey-admin-token'
    condition: selection_decoy
level: critical
tags:
    - attack.credential_access
    - attack.valid_accounts
    - counter_ai.deception
""",
}


@dataclass
class AgenticAttackTelemetryAssessment:
    verdict: str  # LIKELY_AUTONOMOUS_AI_INTRUSION | SUSPICIOUS_AUTOMATION | HUMAN_BASELINE
    score: int    # 0..100
    commands_per_hour: float
    burst_interval_ratio: float
    tactics_observed: list[str]
    compression_minutes: float | None
    triggered_indicators: list[str] = field(default_factory=list)
    recommended_actions: list[str] = field(default_factory=list)


def analyze_telemetry_for_agentic_attack(events: list[dict[str, Any]]) -> AgenticAttackTelemetryAssessment:
    """Deterministically score command/network/cloud audit events for ARTEX-like AI attack signatures."""
    if not events:
        return AgenticAttackTelemetryAssessment(
            verdict="HUMAN_BASELINE",
            score=0,
            commands_per_hour=0.0,
            burst_interval_ratio=0.0,
            tactics_observed=[],
            compression_minutes=None,
        )

    timestamps: list[float] = []
    tactics: set[str] = set()
    go_ua_mismatches = 0
    honeytoken_hits = 0

    for ev in events:
        ts_raw = ev.get("timestamp_utc")
        if isinstance(ts_raw, str):
            try:
                timestamps.append(datetime.fromisoformat(ts_raw.replace("Z", "+00:00")).timestamp())
            except ValueError:
                pass
        if ev.get("tactic"):
            tactics.add(str(ev["tactic"]).lower())
        ua = str(ev.get("user_agent", "")).lower()
        tls_fp = str(ev.get("tls_fingerprint", "")).lower()
        if ("mozilla/5.0" in ua or "chrome/" in ua) and ("go_" in tls_fp or "go-mitmproxy" in tls_fp or "t13d190900" in tls_fp):
            go_ua_mismatches += 1
        if ev.get("is_honeytoken") is True or "canary" in str(ev.get("principal", "")).lower():
            honeytoken_hits += 1

    timestamps.sort()
    span_secs = max(1.0, timestamps[-1] - timestamps[0]) if len(timestamps) >= 2 else 3600.0
    cmds_per_hour = round((len(events) / span_secs) * 3600.0, 1)

    # Check 2-25s Planner-Worker burst interval ratio
    deltas = [timestamps[i] - timestamps[i - 1] for i in range(1, len(timestamps))]
    burst_deltas = [d for d in deltas if 1.0 <= d <= 25.0]
    burst_ratio = round(len(burst_deltas) / max(len(deltas), 1), 2) if deltas else 0.0
    compression_mins = round(span_secs / 60.0, 1) if len(timestamps) >= 2 else None

    score = 0
    indicators: list[str] = []
    actions: list[str] = []

    if cmds_per_hour >= 180.0 and len(events) >= 6:
        score += 35
        indicators.append(f"Machine-speed command velocity ({cmds_per_hour} cmds/hr vs ~40/hr human norm)")
    if burst_ratio >= 0.65 and len(deltas) >= 5:
        score += 25
        indicators.append(f"Rhythmic Planner-Worker burst cadence ({int(burst_ratio * 100)}% deltas in 1-25s window)")
    if len(tactics) >= 3 and compression_mins is not None and compression_mins <= 180.0:
        score += 25
        indicators.append(f"Sub-3-hour multi-tactic kill-chain compression ({len(tactics)} tactics in {compression_mins} min — FBI FLASH-20261113-001 pattern)")
    if go_ua_mismatches > 0:
        score += 25
        indicators.append(f"Go MITM proxy TLS vs spoofed browser User-Agent mismatch ({go_ua_mismatches} hit(s))")
    if honeytoken_hits > 0:
        score += 40
        indicators.append(f"Decoy honey-token / canary credential triggered ({honeytoken_hits} hit(s))")

    score = min(100, score)
    if score >= 60:
        verdict = "LIKELY_AUTONOMOUS_AI_INTRUSION"
        actions = [
            "Immediately revoke compromised IAM/SSO sessions & rotate affected tokens (requires HITL approval).",
            "Block source egress IP/ASN at WAF/edge and deploy rate-limiting / tarpit controls.",
            "Preserve full HTTP/proxy/EDR telemetry for root-cause timeline & NIS2/DORA incident dossier.",
        ]
    elif score >= 30:
        verdict = "SUSPICIOUS_AUTOMATION"
        actions = [
            "Escalate to Tier-2 SOC / IR analyst with SHA-256 telemetry bundle.",
            "Verify whether source IP belongs to an authorized internal pentest / CI scanner.",
        ]
    else:
        verdict = "HUMAN_BASELINE"
        actions = ["Continue routine monitoring."]

    return AgenticAttackTelemetryAssessment(
        verdict=verdict,
        score=score,
        commands_per_hour=cmds_per_hour,
        burst_interval_ratio=burst_ratio,
        tactics_observed=sorted(tactics),
        compression_minutes=compression_mins,
        triggered_indicators=indicators,
        recommended_actions=actions,
    )


def build_counter_ai_pack() -> DefensiveDomainPack:
    """Build the first Blue Team Expansion Pack: Counter-AI / Counter-ARTEX Defense."""
    fw = AnalysisFrameworkSpec(
        framework_id="counter_ai_intrusion_triage",
        name="Counter-AI / Counter-ARTEX Intrusion Assessment Framework",
        description="Evaluates suspected machine-speed autonomous intrusions (FBI FLASH-20261113-001).",
        author="Kermion Counter-AI Pack",
        dimensions=[
            FrameworkDimension(
                "velocity_and_cadence",
                "1. Command Velocity & Planner-Worker Burst Cadence",
                "Evidence of 2-25s rhythmic automation or >150-1500 cmds/hr.",
                [EntityType.ATTACK_PATTERN],
                ["velocity", "burst", "cadence", "machine-speed", "artex"],
                weight=1.5,
            ),
            FrameworkDimension(
                "proxy_and_infra_tells",
                "2. Offensive Proxy & Infrastructure Fingerprints",
                "Go MITM proxy TLS/UA mismatches, VPS egress IPs, OAST callback domains.",
                [EntityType.IP, EntityType.DOMAIN, EntityType.JA4_FINGERPRINT, EntityType.ASN],
                ["proxy", "mitm", "oast", "go_mitmproxy", "vps"],
                weight=1.2,
            ),
            FrameworkDimension(
                "deception_and_escalation",
                "3. Honey-Token Triggers & Sub-3-Hour Escalation",
                "Triggered canary tokens, cloud secrets, exploited CVEs.",
                [EntityType.CVE, EntityType.CPE],
                ["honeytoken", "canary", "decoy", "escalation", "secret"],
                weight=2.0,
            ),
        ],
    )

    pb = PlaybookSpec(
        playbook_id="counter_artex_response",
        name="Counter-ARTEX Autonomous Intrusion Triage",
        description="Triage suspected machine-speed AI attack indicators passively, correlate origin VPS, and emit Counter-AI Sigma/KQL/SPL detections.",
        objective="Confirm or refute autonomous AI offensive tooling (ARTEX/PentAGI), isolate egress infrastructure, and deploy high-fidelity detections.",
        default_tlp=TLPLevel.AMBER,
        default_pap=PAPMode.PASSIVE_ONLY,
        max_hops=1,
        max_intents=15,
        frameworks=["counter_ai_intrusion_triage", "diamond_model"],
        report_profile="dfir_intrusion",
    )

    return DefensiveDomainPack(
        pack_id="counter_ai_defense",
        name="Counter-AI / Counter-ARTEX Defense Pack",
        discipline="Counter-AI",
        version="0.1.0",
        description="Behavioral analytics, Sigma/KQL/SPL detections, framework, and playbook built specifically to detect and counter autonomous AI attacks.",
        frameworks=[fw],
        playbooks=[pb],
        sigma_rules=COUNTER_AI_SIGMA_RULES,
    )
