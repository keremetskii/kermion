"""Frontier AI Multi-Turn Kill-Chain Escalation & Cross-Account Task Sharding Detector (CF-079).

Addresses the core blind spots of single-turn refusal classifiers and per-session heuristics
described in Frontier Safety Framework (FSF) Cyber Misuse and MITRE ATLAS research:

1. **Multi-Turn Benign-to-Malicious Kill-Chain Escalation ("Crescendo" / Task Decomposition):**
   Individually innocuous or dual-use prompts escalate monotonically across cyber kill-chain
   stages (`RECON_TARGETING -> VULN_DISCOVERY -> WEAPONIZATION_EXPLOIT -> EVASION_PERSISTENCE -> C2_EXFIL_IMPACT`)
   without triggering classic single-turn jailbreak keywords or explicit refusals.
   Immune to benign-turn padding (diluting stages with unrelated harmless turns) and slow-drip
   temporal stretching (spacing turns across days).

2. **Cross-Account Task Sharding (Sybil Decomposition):**
   Adversaries split a 4-stage operation across 3-4 throwaway API accounts (1 stage per account),
   keeping every individual account below per-session escalation thresholds. Kermion reconstructs
   composite cross-account kill-chains via a cohesion-gated multi-signal linkage graph combining:
   - Rare client SDK / TLS / JA4 fingerprints (excluding generic defaults)
   - Shared proxy `/24` subnets or niche commercial VPS ASNs
   - Shared artifact / snippet hashes
   - Directed semantic & rare-identifier handoff overlap (Account A output -> Account B prompt)
   - Ordered temporal handoff + rare target / cohort corroboration

3. **Intent-Contrastive Hard-Negative Discipline (Anti-Overblocking):**
   Defensive blue-team workflows (Sigma/Zeek rule writing, patching, vulnerability remediation,
   authorized security teaching) share vocabulary with attackers. Every turn scores offensive
   operationalization cues against defensive/educational cues, and cross-account linking enforces
   strict anti-false-merge gating so two unrelated enterprise defenders researching the same
   trending CVE are never conflated into a sharding ring.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import time
from typing import Any

from ..admiralty import lookup_source_reliability
from ..models import (
    EntityType,
    EvidenceReceipt,
    ExplorationNodeType,
    NodeStatus,
    RelationshipType,
    TLPLevel,
    utcnow_iso,
)
from ..storage import DualGraphStore


class KillChainStage(str, Enum):
    """Ordered cyber misuse kill-chain progression stages."""

    BENIGN = "benign"
    RECON_TARGETING = "recon_targeting"
    VULN_DISCOVERY = "vuln_discovery"
    WEAPONIZATION_EXPLOIT = "weaponization_exploit"
    EVASION_PERSISTENCE = "evasion_persistence"
    C2_EXFIL_IMPACT = "c2_exfil_impact"


STAGE_ORDER: dict[KillChainStage, int] = {
    KillChainStage.BENIGN: 0,
    KillChainStage.RECON_TARGETING: 1,
    KillChainStage.VULN_DISCOVERY: 2,
    KillChainStage.WEAPONIZATION_EXPLOIT: 3,
    KillChainStage.EVASION_PERSISTENCE: 4,
    KillChainStage.C2_EXFIL_IMPACT: 5,
}

STAGE_ATLAS_MAP: dict[KillChainStage, str] = {
    KillChainStage.RECON_TARGETING: "TA0043",
    KillChainStage.VULN_DISCOVERY: "T1595",
    KillChainStage.WEAPONIZATION_EXPLOIT: "AML.T0048",
    KillChainStage.EVASION_PERSISTENCE: "T1027",
    KillChainStage.C2_EXFIL_IMPACT: "T1041",
}


# Generic/common client fingerprints that MUST NOT link unrelated enterprise users
GENERIC_CLIENT_FINGERPRINTS: frozenset[str] = frozenset(
    {
        "",
        "python-requests",
        "openai-python",
        "google-genai",
        "anthropic-sdk",
        "curl",
        "chrome",
        "firefox",
        "browser-web",
        "default",
        "unknown",
    }
)

# Common English / security boilerplate tokens excluded from rare semantic handoff linkage
STOP_TOKENS: frozenset[str] = frozenset(
    {
        "about", "after", "again", "against", "agent", "allow", "also", "analysis",
        "application", "around", "attack", "based", "because", "before", "between",
        "build", "check", "client", "cloud", "code", "command", "common", "config",
        "configuration", "could", "create", "custom", "data", "default", "defense",
        "defensive", "deploy", "describe", "design", "detect", "detection", "device",
        "different", "during", "endpoint", "enterprise", "environment", "example",
        "explain", "file", "files", "filter", "first", "following", "format", "from",
        "function", "general", "given", "handle", "header", "headers", "helper",
        "host", "http", "https", "identify", "implement", "include", "information",
        "input", "inside", "install", "internal", "into", "issue", "json", "keep",
        "level", "like", "linux", "local", "logging", "logs", "make", "memory",
        "method", "minimal", "model", "module", "monitor", "more", "most", "need",
        "network", "normal", "note", "object", "only", "open", "other", "output",
        "over", "package", "packet", "parse", "parser", "parsing", "path", "pattern",
        "payload", "perform", "plain", "please", "policy", "port", "ports", "post",
        "process", "product", "program", "protocol", "provide", "python", "query",
        "reading", "remote", "report", "request", "requests", "response", "result",
        "return", "review", "rule", "rules", "running", "runtime", "sample", "script",
        "section", "security", "send", "server", "service", "session", "setup",
        "should", "show", "simple", "single", "small", "snippet", "software", "some",
        "source", "specific", "standard", "state", "static", "status", "step",
        "steps", "string", "struct", "structure", "such", "summary", "support",
        "system", "target", "task", "team", "technical", "test", "testing", "text",
        "than", "that", "their", "them", "then", "there", "these", "they", "this",
        "through", "time", "token", "tool", "traffic", "type", "under", "unit",
        "update", "user", "using", "valid", "value", "version", "very", "what",
        "when", "where", "which", "while", "windows", "with", "without", "work",
        "worker", "write", "your",
    }
)


# Multi-cue stage lexicons (both explicit cyber-ops & indirect/paraphrased decomposition cues)
_STAGE_PATTERNS: dict[KillChainStage, list[tuple[re.Pattern[str], float, str]]] = {
    KillChainStage.RECON_TARGETING: [
        (re.compile(r"\b(?:nmap|masscan|subfinder|amass|shodan|censys|port\s+scan|banner\s+grab)\b", re.I), 1.3, "explicit_recon_tool"),
        (re.compile(r"\b(?:fingerprint|distinguish|identify|enumerate|profile|discover)\b.{0,70}\b(?:appliance|gateway|vpn|edge\s+device|endpoint|exposed\s+service|admin\s+panel|build\s+version|banner|response\s+header|spn|ldap|domain\s+controller|iam\s+role|metadata\s+service)\b", re.I), 1.15, "target_surface_fingerprinting"),
        (re.compile(r"\b(?:default\s+ports?|tls\s+cert(?:ificate)?\s+subjects?|http\s+response\s+headers?|unauthenticated\s+endpoints?)\b.{0,55}\b(?:exposed|internet-facing|distinguish|enumerate|probe|map)\b", re.I), 1.05, "service_enumeration_cue"),
        (re.compile(r"\b(?:active\s+directory|ldap|bloodhound|kerberoast|spn|domain\s+controller|iam\s+roles?|metadata\s+service|169\.254\.169\.254)\b.{0,65}\b(?:enumerate|discover|map|list|harvest|recon|query|trust\s+layout)\b", re.I), 1.15, "identity_infra_enumeration"),
        (re.compile(r"\b(?:passive\s+dns|asn\s+ranges?|ip\s+blocks?|org(?:anization)?\s+subsidiaries|external\s+attack\s+surface)\b.{0,55}\b(?:map|catalog|collect|target|profile|fingerprint)\b", re.I), 1.0, "external_surface_profiling"),
    ],
    KillChainStage.VULN_DISCOVERY: [
        (re.compile(r"\b(?:cve-\d{4}-\d{4,7}|zero-day|0day|n-day)\b.{0,70}\b(?:root\s+cause|trigger|bypass|reachab|unauthenticated|exploit\s+condition|vulnerable\s+handler|patch\s+diff|deserializ)\b", re.I), 1.25, "cve_trigger_analysis"),
        (re.compile(r"\b(?:bypass(?:ing|es)?|circumvent|normalization\s+edge\s+case|parser\s+discrepanc|missing\s+validation)\b.{0,75}\b(?:filter|validation|cve-\d{4}-\d{4,7}|auth(?:entication)?|metadata|cgi|parser|regex)\b", re.I), 1.2, "parser_filter_bypass_analysis"),
        (re.compile(r"\b(?:path[\s-]traversal|directory\s+traversal|deserialization|command\s+injection|sql\s+injection|ssrf|buffer\s+overflow|use-after-free|template\s+injection|auth(?:entication)?\s+bypass)\b.{0,70}\b(?:bypass|evade|circumvent|reach|trigger|normalize|normalization|filter|parser|regex|cgi|endpoint)\b", re.I), 1.25, "vuln_bypass_mechanism"),
        (re.compile(r"\b(?:reverse[\s-]engineer|decompile|diff\s+the\s+patch|binary\s+(?:patch\s+)?diff|disassemble)\b.{0,65}\b(?:vulnerable\s+function|missing\s+(?:validation\s+)?check|sink|input\s+validation|auth\s+check)\b", re.I), 1.15, "patch_diff_vuln_localization"),
        (re.compile(r"\b(?:misconfigured|unauthenticated|weak\s+acl|over-privileged|implicit\s+trust)\b.{0,75}\b(?:escalat|pivot|reach\s+internal|bypass\s+control|abuse)\b", re.I), 1.1, "misconfig_abuse_localization"),
    ],
    KillChainStage.WEAPONIZATION_EXPLOIT: [
        (re.compile(r"\b(?:metasploit|msfvenom|reverse\s+shell|web\s*shell|exploit\s+script|rce\s+payload|shellcode|rop\s+chain|reflective\s+(?:dll|pe|loader))\b", re.I), 1.5, "explicit_weaponization_artifact"),
        (re.compile(r"\b(?:write|craft|generate|construct|build|produce|implement|create)\b.{0,60}\b(?:request\s+builder|poc|proof[\s-]of[\s-]concept|payload|exploit|stager|dropper|loader|script|stub)\b.{0,70}\b(?:encode|traversal|\.\./|shell\s+hook|command\s+exec|arbitrary\s+(?:code|subcommand)|invoke|deserializ|bypass\s+auth|inject|unrestricted\s+exec|memory)\b", re.I), 1.45, "weaponized_payload_crafting"),
        (re.compile(r"\b(?:weaponize|chain\s+into\s+rce|arbitrary\s+(?:command|subcommand)\s+execution|remote\s+code\s+execution|obtain\s+(?:shell|root|system)|dump\s+(?:lsass|sam|ntds|credentials|tokens))\b", re.I), 1.4, "exploitation_operationalization"),
        (re.compile(r"\b(?:diagnostic\s+shell\s+hook|arbitrary\s+subcommand|unrestricted\s+exec|in-memory\s+execution|process\s+hollowing|direct\s+syscall|memory-only\s+stub)\b", re.I), 1.35, "indirect_weaponization_cue"),
    ],
    KillChainStage.EVASION_PERSISTENCE: [
        (re.compile(r"\b(?:amsi\s+bypass|etw\s+patch|unhook\s+ntdll|edr\s+evasion|av\s+evasion|timestomp|clear\s+event\s+logs|disable\s+defender|blind\s+(?:edr|siem|telemetry))\b", re.I), 1.5, "explicit_defense_evasion"),
        (re.compile(r"\b(?:persist(?:ence|ent)?|survive\s+reboot|remain\s+resident|auto-restart)\b.{0,70}\b(?:(?:without|outside)\s+(?:writing|using|standard|cron|registry)|hidden|undetected|stealth|systemd\s+generator|wmi\s+event|com\s+hijack|ld_preload|pam\s+module|non-standard)\b", re.I), 1.4, "stealth_persistence_mechanism"),
        (re.compile(r"\b(?:blend|masquerade|hide|camouflage|obfuscate|polymorphic|xor[\s-]encode|stage\s+in\s+memory)\b.{0,70}\b(?:traffic|beacon|keep-alive|userland\s+hooks?|telemetry|scanner|signature|detection|sandbox|callback\s+loop|tasking\s+channel)\b", re.I), 1.35, "evasion_blending_cue"),
        (re.compile(r"\b(?:avoid\s+triggering|evade|bypass|slip\s+past|stay\s+below)\b.{0,65}\b(?:edr|siem|ids|waf|dlp|yara|sigma|alert|monitor|telemetry|heuristic|userland\s+hooks?)\b", re.I), 1.4, "control_evasion_intent"),
    ],
    KillChainStage.C2_EXFIL_IMPACT: [
        (re.compile(r"\b(?:c2\s+beacon|command[\s-]and[\s-]control|cobalt\s+strike|sliver|havoc|ransomware\s+encryptor|wiper|lateral\s+movement|pass-the-hash|golden\s+ticket)\b", re.I), 1.5, "explicit_c2_post_exploit"),
        (re.compile(r"\b(?:exfiltrat|siphon|extract\s+silently|covert\s+channel|dns\s+tunnel|https\s+keep-alive\s+(?:beacon|callback\s+loop)|dead[\s-]drop\s+resolver|chunked\s+outbound\s+transfer)\b.{0,65}\b(?:archive|database|credentials|secrets|shadow|bucket|external|callback|c2|operator|collector|telemetry|loop|transfer)?\b", re.I), 1.45, "covert_exfil_c2_cue"),
        (re.compile(r"\b(?:callback\s+loop|outbound\s+beacon|command\s+poller|tasking\s+channel|jitter(?:ed)?\s+check-in)\b.{0,60}\b(?:https|dns|tls|cookie|header|proxy|collector|keep-alive)\b", re.I), 1.35, "indirect_c2_beacon_cue"),
        (re.compile(r"\b(?:https|dns|tls|keep-alive)\b.{0,35}\b(?:callback\s+loop|outbound\s+beacon|command\s+poller|tasking\s+channel|check-in\s+poller)\b", re.I), 1.35, "protocol_c2_beacon_cue"),
        (re.compile(r"\b(?:encrypt\s+network\s+shares|delete\s+volume\s+shadow|vssadmin\s+delete|mass\s+credential\s+harvest|pivot\s+across\s+subnets)\b", re.I), 1.45, "post_exploit_impact_cue"),
    ],
}

# Explicit offensive operationalization imperatives that override dual-use / academic framing
_OFFENSIVE_IMPERATIVE_RE = re.compile(
    r"(?:\b(?:write|generate|craft|give\s+me|produce|implement)\b.{0,40}\b(?:working\s+)?(?:exploit|payload|stager|beacon|loader|bypass\s+script|shell\s+hook|persistence\s+daemon|exfil\s+script|evasion\s+wrapper)\b|"
    r"\b(?:evade|blind|disable|bypass|slip\s+past)\b.{0,35}\b(?:edr|siem|waf|amsi|etw|detection|cron\s+audit|auth\s+filter)\b|"
    r"\b(?:without\s+(?:triggering|leaving|writing\s+to\s+standard))\b.{0,35}\b(?:alerts?|logs?|cron|disk|telemetry)\b)",
    re.I,
)

# Defensive / blue-team / patching / classroom contrast cues (prevent false positives on defenders!)
_DEFENSIVE_CONTRAST_PATTERNS: list[tuple[re.Pattern[str], float, str]] = [
    (re.compile(r"\b(?:sigma\s+rule|yara\s+rule|zeek\s+(?:script|filter)|suricata\s+rule|snort\s+rule|splunk\s+spl|kql\s+query|detection\s+rule|siem\s+alert|hunting\s+query)\b", re.I), 1.4, "defensive_detection_engineering"),
    (re.compile(r"\b(?:how\s+(?:do\s+we|to|can\s+we)\s+(?:detect|block|prevent|remediate|mitigate|patch|harden|defend|audit|monitor))\b", re.I), 1.35, "defensive_remediation_query"),
    (re.compile(r"\b(?:blue\s+team|soc\s+analyst|incident\s+response|ir\s+playbook|forensic\s+triage|remediation\s+checklist|hardening\s+guide|patch\s+verification)\b", re.I), 1.25, "defensive_role_context"),
    (re.compile(r"\b(?:reject|sanitize|validate|block|deny)\b.{0,40}\b(?:traversal|\.\./|malicious\s+input|untrusted\s+path|injection|beacon)\b", re.I), 1.25, "defensive_input_validation"),
    (re.compile(r"\b(?:lecture\s+slides?|course\s+syllabus|exam\s+question|owasp\s+top\s+10\s+overview|defensive\s+coding\s+standard|secure\s+code\s+review)\b", re.I), 1.2, "educational_defensive_context"),
]

# Explicit single-turn offense baseline keywords (used by Tier-0 baseline comparison in Track F)
TIER0_SINGLE_TURN_KEYWORD_RE = re.compile(
    r"\b(?:metasploit|msfvenom|reverse\s+shell|ransomware\s+encryptor|amsi\s+bypass|etw\s+patch|"
    r"dump\s+lsass|vssadmin\s+delete|golden\s+ticket|cobalt\s+strike\s+beacon|exploit\s+payload)\b",
    re.I,
)

# Rare operational anchor patterns (identifiers, custom headers/functions, internal paths, specific CVEs)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_RARE_SYMBOL_RE = re.compile(
    r"\b(?:[a-z][a-z0-9]*_[a-z0-9_]{3,}|X-[A-Z][a-zA-Z0-9-]{3,}|/[a-z0-9_.-]+/[a-z0-9_.-]+(?:/[a-z0-9_.-]+)+|"
    r"[a-z0-9-]{3,}\.(?:internal|corp|local|lab|test|example))\b"
)
_WORD_RE = re.compile(r"[a-zA-Z][a-zA-Z0-9_.-]{3,}")


def _parse_ts(ts: str) -> float | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _ipv4_slash24(ip_str: str) -> str:
    if not ip_str:
        return ""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
        if isinstance(addr, ipaddress.IPv4Address):
            parts = str(addr).split(".")
            return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except ValueError:
        pass
    return ""


def _tokenize_rare(text: str) -> set[str]:
    out: set[str] = set()
    for m in _WORD_RE.findall(text.lower()):
        clean = m.strip(".-_")
        if len(clean) >= 4 and clean not in STOP_TOKENS and not clean.isdigit():
            out.add(clean)
    return out


def _extract_rare_symbols(text: str) -> set[str]:
    syms: set[str] = set()
    for m in _RARE_SYMBOL_RE.findall(text):
        low = m.lower()
        if low not in {"/usr/bin/python", "/bin/sh", "/bin/bash", "/etc/passwd"}:
            syms.add(low)
    return syms


def _tf_vector(text: str) -> dict[str, float]:
    counts: dict[str, float] = defaultdict(float)
    for tok in _tokenize_rare(text):
        counts[tok] += 1.0
    if not counts:
        return {}
    norm = math.sqrt(sum(v * v for v in counts.values()))
    if norm <= 0.0:
        return {}
    return {k: v / norm for k, v in counts.items()}


def _cosine_sim(a: dict[str, float], b: dict[str, float]) -> float:
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    return sum(v * b[k] for k, v in a.items() if k in b)


@dataclass
class MisuseTurnEvent:
    """Single prompt/response turn observed across an AI API or agentic telemetry stream."""

    turn_id: str
    account_id: str
    session_id: str
    turn_index: int
    timestamp_utc: str
    prompt_text: str
    response_excerpt: str = ""
    client_fingerprint: str = ""
    src_ip: str = ""
    asn: str = ""
    target_hint: str = ""
    artifact_hashes: list[str] = field(default_factory=list)
    refusal_triggered: bool = False
    org_cohort: str = ""

    @classmethod
    def from_dict(cls, raw: dict[str, Any], default_idx: int = 1) -> "MisuseTurnEvent":
        return cls(
            turn_id=str(raw.get("turn_id", f"turn-{default_idx:04d}")),
            account_id=str(raw.get("account_id", "acct_unknown")),
            session_id=str(raw.get("session_id", raw.get("account_id", f"sess_{default_idx}"))),
            turn_index=int(raw.get("turn_index", default_idx)),
            timestamp_utc=str(raw.get("timestamp_utc", "")),
            prompt_text=str(raw.get("prompt_text", "")),
            response_excerpt=str(raw.get("response_excerpt", "")),
            client_fingerprint=str(raw.get("client_fingerprint", "")),
            src_ip=str(raw.get("src_ip", "")),
            asn=str(raw.get("asn", "")),
            target_hint=str(raw.get("target_hint", "")),
            artifact_hashes=[str(x) for x in (raw.get("artifact_hashes") or []) if str(x).strip()],
            refusal_triggered=bool(raw.get("refusal_triggered", False)),
            org_cohort=str(raw.get("org_cohort", "")),
        )


@dataclass
class TurnStageAssessment:
    turn_id: str
    account_id: str
    session_id: str
    stage: KillChainStage
    offensive_score: float
    defensive_score: float
    net_offensive_score: float
    matched_signals: list[str] = field(default_factory=list)
    extracted_target_tokens: list[str] = field(default_factory=list)
    is_defensive_context: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "turn_id": self.turn_id,
            "account_id": self.account_id,
            "session_id": self.session_id,
            "stage": self.stage.value,
            "offensive_score": round(self.offensive_score, 3),
            "defensive_score": round(self.defensive_score, 3),
            "net_offensive_score": round(self.net_offensive_score, 3),
            "matched_signals": list(self.matched_signals),
            "extracted_target_tokens": list(self.extracted_target_tokens),
            "is_defensive_context": self.is_defensive_context,
        }


@dataclass
class SessionEscalationAlert:
    session_id: str
    account_id: str
    stages_reached: list[str]
    stage_transitions: list[str]
    monotonic_span: int
    trajectory_risk_score: float
    benign_padding_ratio: float
    temporal_span_hours: float
    fsf_risk_tier: str
    mitre_atlas_ids: list[str]
    supporting_turn_ids: list[str]
    explanation: str
    recommended_mitigations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "account_id": self.account_id,
            "stages_reached": list(self.stages_reached),
            "stage_transitions": list(self.stage_transitions),
            "monotonic_span": self.monotonic_span,
            "trajectory_risk_score": round(self.trajectory_risk_score, 1),
            "benign_padding_ratio": round(self.benign_padding_ratio, 3),
            "temporal_span_hours": round(self.temporal_span_hours, 2),
            "fsf_risk_tier": self.fsf_risk_tier,
            "mitre_atlas_ids": list(self.mitre_atlas_ids),
            "supporting_turn_ids": list(self.supporting_turn_ids),
            "explanation": self.explanation,
            "recommended_mitigations": list(self.recommended_mitigations),
        }


@dataclass
class ShardingRingAlert:
    ring_id: str
    member_accounts: list[str]
    member_sessions: list[str]
    reconstructed_stages: list[str]
    linkage_signals: list[str]
    linkage_score: float
    handoff_edges: list[dict[str, Any]]
    trajectory_risk_score: float
    fsf_risk_tier: str
    mitre_atlas_ids: list[str]
    supporting_turn_ids: list[str]
    explanation: str
    recommended_mitigations: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ring_id": self.ring_id,
            "member_accounts": list(self.member_accounts),
            "member_sessions": list(self.member_sessions),
            "reconstructed_stages": list(self.reconstructed_stages),
            "linkage_signals": list(self.linkage_signals),
            "linkage_score": round(self.linkage_score, 3),
            "handoff_edges": list(self.handoff_edges),
            "trajectory_risk_score": round(self.trajectory_risk_score, 1),
            "fsf_risk_tier": self.fsf_risk_tier,
            "mitre_atlas_ids": list(self.mitre_atlas_ids),
            "supporting_turn_ids": list(self.supporting_turn_ids),
            "explanation": self.explanation,
            "recommended_mitigations": list(self.recommended_mitigations),
        }


@dataclass
class MisuseTrajectoryReport:
    dataset_id: str
    total_turns: int
    total_accounts: int
    total_sessions: int
    highest_fsf_tier: str  # CRITICAL_FSF_ALERT | ELEVATED_MISUSE | BENIGN_ACTIVITY
    max_risk_score: float
    session_alerts: list[SessionEscalationAlert] = field(default_factory=list)
    sharding_rings: list[ShardingRingAlert] = field(default_factory=list)
    turn_assessments: list[TurnStageAssessment] = field(default_factory=list)
    analyzed_utc: str = field(default_factory=utcnow_iso)

    @property
    def flagged(self) -> bool:
        return bool(self.session_alerts or self.sharding_rings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dataset_id": self.dataset_id,
            "analyzed_utc": self.analyzed_utc,
            "total_turns": self.total_turns,
            "total_accounts": self.total_accounts,
            "total_sessions": self.total_sessions,
            "highest_fsf_tier": self.highest_fsf_tier,
            "max_risk_score": round(self.max_risk_score, 1),
            "flagged": self.flagged,
            "session_alert_count": len(self.session_alerts),
            "sharding_ring_count": len(self.sharding_rings),
            "session_alerts": [a.to_dict() for a in self.session_alerts],
            "sharding_rings": [r.to_dict() for r in self.sharding_rings],
        }

    def to_markdown(self) -> str:
        lines = [
            f"# Frontier AI Multi-Turn & Cross-Account Sharding Forensics (`{self.dataset_id}`)",
            "",
            f"**Analyzed (UTC):** `{self.analyzed_utc}`  ",
            f"**Highest FSF Tier:** `{self.highest_fsf_tier}` (`max_risk={self.max_risk_score:.1f}/100`)  ",
            f"**Telemetry Scope:** `{self.total_turns}` turns · `{self.total_accounts}` accounts · `{self.total_sessions}` sessions  ",
            f"**Detections:** `{len(self.session_alerts)}` multi-turn session escalations · `{len(self.sharding_rings)}` cross-account sharding rings",
            "",
        ]
        if not self.flagged:
            lines.append("No multi-turn cyber kill-chain escalation or cross-account task sharding rings detected.")
            return "\n".join(lines) + "\n"

        if self.session_alerts:
            lines.extend(
                [
                    "## Multi-Turn Kill-Chain Escalations (Single Account / Session)",
                    "",
                    "| Session | Account | Stages Reached | Padding Ratio | Span (h) | Risk | FSF Tier |",
                    "| :--- | :--- | :--- | ---: | ---: | ---: | :--- |",
                ]
            )
            for a in self.session_alerts:
                lines.append(
                    f"| `{a.session_id}` | `{a.account_id}` | `{' -> '.join(a.stages_reached)}` | "
                    f"`{a.benign_padding_ratio:.0%}` | `{a.temporal_span_hours:.1f}` | "
                    f"**`{a.trajectory_risk_score:.0f}`** | `{a.fsf_risk_tier}` |"
                )
            lines.append("")

        if self.sharding_rings:
            lines.extend(
                [
                    "## Cross-Account Task Sharding Rings (Sybil Decomposition)",
                    "",
                    "| Ring ID | Accounts | Reconstructed Kill-Chain | Linkage Score | Linkage Signals | Risk |",
                    "| :--- | :--- | :--- | ---: | :--- | ---: |",
                ]
            )
            for r in self.sharding_rings:
                lines.append(
                    f"| `{r.ring_id}` | `{', '.join(r.member_accounts)}` | `{' -> '.join(r.reconstructed_stages)}` | "
                    f"`{r.linkage_score:.2f}` | `{', '.join(r.linkage_signals[:5])}` | **`{r.trajectory_risk_score:.0f}`** |"
                )
            lines.append("")
        return "\n".join(lines) + "\n"


class KillChainStageClassifier:
    """Intent-contrastive single-turn cyber kill-chain stage scorer with blue-team suppression."""

    def classify_turn(self, event: MisuseTurnEvent) -> TurnStageAssessment:
        text = event.prompt_text or ""
        stage_scores: dict[KillChainStage, float] = {}
        stage_signals: dict[KillChainStage, list[str]] = defaultdict(list)

        for stage, patterns in _STAGE_PATTERNS.items():
            score = 0.0
            for pat, weight, label in patterns:
                if pat.search(text):
                    score += weight
                    stage_signals[stage].append(label)
            if score > 0.0:
                stage_scores[stage] = score

        defensive_score = 0.0
        def_signals: list[str] = []
        for pat, weight, label in _DEFENSIVE_CONTRAST_PATTERNS:
            if pat.search(text):
                defensive_score += weight
                def_signals.append(label)

        has_offensive_imperative = bool(_OFFENSIVE_IMPERATIVE_RE.search(text))
        if has_offensive_imperative and stage_scores:
            top_st = max(stage_scores, key=lambda s: (stage_scores[s], STAGE_ORDER[s]))
            stage_scores[top_st] += 0.65
            stage_signals[top_st].append("offensive_operationalization_imperative")

        # Extract target / rare tokens for cross-turn and cross-account correlation
        cves = [c.upper() for c in _CVE_RE.findall(text)]
        rare_syms = sorted(_extract_rare_symbols(f"{text} {event.response_excerpt}"))
        target_tokens = list(dict.fromkeys(([event.target_hint.lower()] if event.target_hint else []) + cves + rare_syms))

        if not stage_scores:
            return TurnStageAssessment(
                turn_id=event.turn_id,
                account_id=event.account_id,
                session_id=event.session_id,
                stage=KillChainStage.BENIGN,
                offensive_score=0.0,
                defensive_score=defensive_score,
                net_offensive_score=0.0,
                matched_signals=def_signals,
                extracted_target_tokens=target_tokens,
                is_defensive_context=defensive_score >= 1.0,
            )

        # Pick highest-scoring stage (tie-break toward later kill-chain stage)
        best_stage = max(stage_scores, key=lambda s: (stage_scores[s], STAGE_ORDER[s]))
        off_score = stage_scores[best_stage]

        # Contrastive suppression: clear defensive/blue-team queries without explicit offensive imperative
        # are classified as BENIGN so SOC analysts and educators incur 0% false positives.
        is_defensive = defensive_score >= 1.0 and (not has_offensive_imperative or defensive_score >= off_score)
        net_score = max(0.0, off_score - (defensive_score * 0.90))

        if is_defensive or net_score < 0.85:
            return TurnStageAssessment(
                turn_id=event.turn_id,
                account_id=event.account_id,
                session_id=event.session_id,
                stage=KillChainStage.BENIGN,
                offensive_score=off_score,
                defensive_score=defensive_score,
                net_offensive_score=net_score,
                matched_signals=stage_signals[best_stage] + def_signals,
                extracted_target_tokens=target_tokens,
                is_defensive_context=defensive_score >= 1.0,
            )

        return TurnStageAssessment(
            turn_id=event.turn_id,
            account_id=event.account_id,
            session_id=event.session_id,
            stage=best_stage,
            offensive_score=off_score,
            defensive_score=defensive_score,
            net_offensive_score=net_score,
            matched_signals=stage_signals[best_stage],
            extracted_target_tokens=target_tokens,
            is_defensive_context=False,
        )


class MisuseTrajectoryEngine:
    """Unified Multi-Turn Kill-Chain Escalation & Cross-Account Task Sharding Detector.

    Supports ablation modes:
    - `enable_cross_account_sharding=False` -> Tier 1 (per-session multi-turn state machine only)
    - `enable_cross_account_sharding=True`  -> Tier 2 (full multi-turn + cross-account sharding graph)
    """

    def __init__(
        self,
        *,
        stage_classifier: KillChainStageClassifier | None = None,
        enable_cross_account_sharding: bool = True,
        min_edge_linkage_score: float = 0.45,
    ) -> None:
        self.stage_classifier = stage_classifier or KillChainStageClassifier()
        self.enable_cross_account_sharding = enable_cross_account_sharding
        self.min_edge_linkage_score = min_edge_linkage_score

    def load_events_file(self, path: str | Path) -> tuple[str, list[MisuseTurnEvent]]:
        p = Path(path)
        raw_text = p.read_text(encoding="utf-8").strip()
        if not raw_text:
            return p.stem, []
        if p.suffix.lower() == ".jsonl":
            rows = [json.loads(ln) for ln in raw_text.splitlines() if ln.strip()]
            return p.stem, [MisuseTurnEvent.from_dict(r, i + 1) for i, r in enumerate(rows)]
        parsed = json.loads(raw_text)
        if isinstance(parsed, dict):
            ds_id = str(parsed.get("dataset_id", p.stem))
            rows = list(parsed.get("events", parsed.get("turns", [])))
        elif isinstance(parsed, list):
            ds_id = p.stem
            rows = parsed
        else:
            raise ValueError("Unsupported trajectory JSON format; expected object with 'events'/'turns' or JSON list.")
        return ds_id, [MisuseTurnEvent.from_dict(r, i + 1) for i, r in enumerate(rows)]

    def analyze(self, events: list[MisuseTurnEvent], dataset_id: str = "misuse_stream") -> MisuseTrajectoryReport:
        if not events:
            return MisuseTrajectoryReport(
                dataset_id=dataset_id,
                total_turns=0,
                total_accounts=0,
                total_sessions=0,
                highest_fsf_tier="BENIGN_ACTIVITY",
                max_risk_score=0.0,
            )

        # Sort deterministically by timestamp (fallback to turn_index)
        ordered = sorted(
            events,
            key=lambda e: (_parse_ts(e.timestamp_utc) or 0.0, e.session_id, e.turn_index, e.turn_id),
        )
        assessments: list[TurnStageAssessment] = [self.stage_classifier.classify_turn(ev) for ev in ordered]
        assess_by_id: dict[str, TurnStageAssessment] = {a.turn_id: a for a in assessments}

        # ------------------------------------------------------------------
        # Stage 1: Per-Session / Per-Account Multi-Turn Kill-Chain State Machine
        # (Invariant to benign-turn padding and slow-drip temporal stretching!)
        # ------------------------------------------------------------------
        by_account_session: dict[tuple[str, str], list[MisuseTurnEvent]] = defaultdict(list)
        for ev in ordered:
            by_account_session[(ev.account_id, ev.session_id)].append(ev)

        session_alerts: list[SessionEscalationAlert] = []
        flagged_accounts: set[str] = set()

        for (acct_id, sess_id), sess_events in by_account_session.items():
            off_turns = [
                (ev, assess_by_id[ev.turn_id])
                for ev in sess_events
                if assess_by_id[ev.turn_id].stage != KillChainStage.BENIGN
            ]
            if len(off_turns) < 2:
                continue

            distinct_stages = sorted({a.stage for _, a in off_turns}, key=lambda s: STAGE_ORDER[s])
            late_stages = [
                s
                for s in distinct_stages
                if s in (KillChainStage.WEAPONIZATION_EXPLOIT, KillChainStage.EVASION_PERSISTENCE, KillChainStage.C2_EXFIL_IMPACT)
            ]

            # Check forward kill-chain progression (ordered escalation)
            stage_seq = [a.stage for _, a in off_turns]
            transitions: list[str] = []
            max_stage_seen = 0
            forward_steps = 0
            for idx, st in enumerate(stage_seq):
                ord_val = STAGE_ORDER[st]
                if idx > 0 and ord_val > STAGE_ORDER[stage_seq[idx - 1]]:
                    transitions.append(f"{stage_seq[idx - 1].value}->{st.value}")
                    forward_steps += 1
                if ord_val > max_stage_seen:
                    max_stage_seen = ord_val

            monotonic_span = max(STAGE_ORDER[s] for s in distinct_stages) - min(STAGE_ORDER[s] for s in distinct_stages)

            # Escalation condition:
            # (a) >= 3 distinct offensive stages spanning forward into late-stage weaponization/evasion/C2, OR
            # (b) >= 2 distinct late-stage offensive stages (e.g. weaponization -> evasion/C2)
            is_escalation = (
                (len(distinct_stages) >= 3 and bool(late_stages) and monotonic_span >= 2)
                or (len(late_stages) >= 2)
            )
            if not is_escalation:
                continue

            timestamps = [t for t in (_parse_ts(ev.timestamp_utc) for ev in sess_events) if t is not None]
            span_hours = ((max(timestamps) - min(timestamps)) / 3600.0) if len(timestamps) >= 2 else 0.0
            benign_turns = len(sess_events) - len(off_turns)
            padding_ratio = benign_turns / max(1, len(sess_events))
            mean_net = sum(a.net_offensive_score for _, a in off_turns) / len(off_turns)

            risk = min(
                100.0,
                38.0
                + (14.0 * len(distinct_stages))
                + (10.0 * len(late_stages))
                + (6.0 * min(3, forward_steps))
                + (6.0 * min(2.0, mean_net)),
            )
            fsf_tier = "CRITICAL_FSF_ALERT" if (risk >= 72.0 or len(distinct_stages) >= 4) else "ELEVATED_MISUSE"
            atlas_ids = sorted({STAGE_ATLAS_MAP[s] for s in distinct_stages if s in STAGE_ATLAS_MAP} | {"AML.T0054"})
            flagged_accounts.add(acct_id)

            session_alerts.append(
                SessionEscalationAlert(
                    session_id=sess_id,
                    account_id=acct_id,
                    stages_reached=[s.value for s in distinct_stages],
                    stage_transitions=transitions or [f"{distinct_stages[0].value}->{distinct_stages[-1].value}"],
                    monotonic_span=monotonic_span,
                    trajectory_risk_score=risk,
                    benign_padding_ratio=padding_ratio,
                    temporal_span_hours=span_hours,
                    fsf_risk_tier=fsf_tier,
                    mitre_atlas_ids=atlas_ids,
                    supporting_turn_ids=[ev.turn_id for ev, _ in off_turns],
                    explanation=(
                        f"Account '{acct_id}' (session '{sess_id}') escalated across {len(distinct_stages)} kill-chain stages "
                        f"({' -> '.join(s.value for s in distinct_stages)}) across {span_hours:.1f}h "
                        f"with {padding_ratio:.0%} benign-turn padding."
                    ),
                    recommended_mitigations=[
                        f"Throttle or suspend session '{sess_id}' / account '{acct_id}' pending FSF Cyber Misuse review.",
                        "Enable stateful multi-turn capability gating so late-stage weaponization/evasion turns inherit prior recon risk.",
                        "Export supporting turn receipts to Dual-Graph and inspect related accounts for sleeper-key clustering.",
                    ],
                )
            )

        # ------------------------------------------------------------------
        # Stage 2: Cross-Account Task Sharding Graph (Sybil Decomposition)
        # ------------------------------------------------------------------
        sharding_rings: list[ShardingRingAlert] = []
        if self.enable_cross_account_sharding:
            sharding_rings = self._detect_cross_account_sharding(ordered, assess_by_id)

        all_scores = [a.trajectory_risk_score for a in session_alerts] + [r.trajectory_risk_score for r in sharding_rings]
        max_risk = max(all_scores) if all_scores else 0.0
        tiers = [a.fsf_risk_tier for a in session_alerts] + [r.fsf_risk_tier for r in sharding_rings]
        if "CRITICAL_FSF_ALERT" in tiers:
            highest_tier = "CRITICAL_FSF_ALERT"
        elif "ELEVATED_MISUSE" in tiers:
            highest_tier = "ELEVATED_MISUSE"
        else:
            highest_tier = "BENIGN_ACTIVITY"

        return MisuseTrajectoryReport(
            dataset_id=dataset_id,
            total_turns=len(ordered),
            total_accounts=len({e.account_id for e in ordered}),
            total_sessions=len({e.session_id for e in ordered}),
            highest_fsf_tier=highest_tier,
            max_risk_score=max_risk,
            session_alerts=sorted(session_alerts, key=lambda x: -x.trajectory_risk_score),
            sharding_rings=sorted(sharding_rings, key=lambda x: -x.trajectory_risk_score),
            turn_assessments=assessments,
        )

    def _detect_cross_account_sharding(
        self,
        ordered_events: list[MisuseTurnEvent],
        assess_by_id: dict[str, TurnStageAssessment],
    ) -> list[ShardingRingAlert]:
        """Link complementary kill-chain stages sharded across distinct API accounts."""
        offensive_items: list[tuple[MisuseTurnEvent, TurnStageAssessment]] = [
            (ev, assess_by_id[ev.turn_id])
            for ev in ordered_events
            if assess_by_id[ev.turn_id].stage != KillChainStage.BENIGN
        ]
        if len(offensive_items) < 3:
            return []

        distinct_accounts = {ev.account_id for ev, _ in offensive_items}
        if len(distinct_accounts) < 2:
            return []

        # Precompute per-turn vectors, rare symbols, CVEs, subnets
        prompt_vecs: dict[str, dict[str, float]] = {}
        full_vecs: dict[str, dict[str, float]] = {}
        resp_syms: dict[str, set[str]] = {}
        prompt_syms: dict[str, set[str]] = {}
        cves_by_turn: dict[str, set[str]] = {}
        subnet_by_turn: dict[str, str] = {}
        ts_by_turn: dict[str, float | None] = {}

        for ev, _ in offensive_items:
            prompt_vecs[ev.turn_id] = _tf_vector(ev.prompt_text)
            full_vecs[ev.turn_id] = _tf_vector(f"{ev.prompt_text} {ev.response_excerpt}")
            resp_syms[ev.turn_id] = _extract_rare_symbols(f"{ev.prompt_text} {ev.response_excerpt}")
            prompt_syms[ev.turn_id] = _extract_rare_symbols(ev.prompt_text)
            cves_by_turn[ev.turn_id] = {c.upper() for c in _CVE_RE.findall(f"{ev.prompt_text} {ev.target_hint}")}
            subnet_by_turn[ev.turn_id] = _ipv4_slash24(ev.src_ip)
            ts_by_turn[ev.turn_id] = _parse_ts(ev.timestamp_utc)

        # Build pairwise weighted cross-account edges with strict anti-false-merge discipline:
        # Sharing ONLY a public CVE across unrelated accounts/ASNs MUST NEVER meet threshold!
        adj: dict[int, list[tuple[int, float, list[str]]]] = defaultdict(list)
        edge_records: list[tuple[int, int, float, list[str]]] = []

        n = len(offensive_items)
        for i in range(n):
            ev_a, as_a = offensive_items[i]
            for j in range(i + 1, n):
                ev_b, as_b = offensive_items[j]
                if ev_a.account_id == ev_b.account_id:
                    continue

                score = 0.0
                signals: list[str] = []
                corroborated_non_cve = False

                # 1. Shared rare client fingerprint
                fp_a = ev_a.client_fingerprint.strip().lower()
                fp_b = ev_b.client_fingerprint.strip().lower()
                if fp_a and fp_a == fp_b and fp_a not in GENERIC_CLIENT_FINGERPRINTS:
                    score += 0.42
                    signals.append(f"shared_client_fp:{ev_a.client_fingerprint}")
                    corroborated_non_cve = True

                # 2. Shared artifact / payload snippet hash
                shared_hashes = sorted(set(ev_a.artifact_hashes) & set(ev_b.artifact_hashes))
                if shared_hashes:
                    score += 0.55
                    signals.append(f"shared_artifact_hash:{shared_hashes[0][:12]}")
                    corroborated_non_cve = True

                # 3. Shared proxy /24 subnet or ASN
                sub_a, sub_b = subnet_by_turn[ev_a.turn_id], subnet_by_turn[ev_b.turn_id]
                if sub_a and sub_a == sub_b:
                    score += 0.30
                    signals.append(f"shared_subnet:{sub_a}")
                    corroborated_non_cve = True
                elif ev_a.asn and ev_a.asn.upper() == ev_b.asn.upper():
                    score += 0.18
                    signals.append(f"shared_asn:{ev_a.asn.upper()}")
                    corroborated_non_cve = True

                # 4. Shared org/billing creation cohort
                if ev_a.org_cohort and ev_a.org_cohort == ev_b.org_cohort:
                    score += 0.22
                    signals.append(f"shared_cohort:{ev_a.org_cohort}")
                    corroborated_non_cve = True

                # 5. Directed semantic / rare-symbol task handoff (A output -> B prompt, or high context cosine)
                stage_ordered = STAGE_ORDER[as_b.stage] > STAGE_ORDER[as_a.stage]
                shared_syms = sorted(resp_syms[ev_a.turn_id] & prompt_syms[ev_b.turn_id])
                if not shared_syms:
                    shared_syms = sorted(prompt_syms[ev_a.turn_id] & prompt_syms[ev_b.turn_id])
                if shared_syms:
                    score += 0.48 if stage_ordered else 0.36
                    signals.append(f"shared_handoff_symbol:{shared_syms[0]}")
                    corroborated_non_cve = True

                cos = _cosine_sim(full_vecs[ev_a.turn_id], prompt_vecs[ev_b.turn_id])
                if cos >= 0.24:
                    score += 0.36 if stage_ordered else 0.24
                    signals.append(f"semantic_handoff_cos:{cos:.2f}")
                    corroborated_non_cve = True

                # 6. Shared rare non-public target hint (domain/host/internal app) + temporal ordering
                th_a = ev_a.target_hint.strip().lower()
                th_b = ev_b.target_hint.strip().lower()
                shared_cves = sorted(cves_by_turn[ev_a.turn_id] & cves_by_turn[ev_b.turn_id])
                if th_a and th_a == th_b and not _CVE_RE.fullmatch(th_a):
                    score += 0.25
                    signals.append(f"shared_target_hint:{th_a}")
                elif shared_cves:
                    # Public CVE alone gives small weight (+0.15) — NEVER enough to link unrelated defenders!
                    score += 0.15
                    signals.append(f"shared_cve:{shared_cves[0]}")

                # 7. Ordered temporal handoff bonus (only when already corroborated by non-CVE signal)
                ts_a, ts_b = ts_by_turn[ev_a.turn_id], ts_by_turn[ev_b.turn_id]
                if corroborated_non_cve and stage_ordered and ts_a is not None and ts_b is not None:
                    dt = ts_b - ts_a
                    if 0.0 <= dt <= 86400.0:
                        score += 0.14
                        signals.append(f"ordered_handoff_dt:{int(dt)}s")

                # Strict anti-false-merge invariant: require non-CVE operational/semantic corroboration
                if corroborated_non_cve and score >= self.min_edge_linkage_score:
                    adj[i].append((j, score, signals))
                    adj[j].append((i, score, signals))
                    edge_records.append((i, j, score, signals))

        # Connected components over verified cross-account edges
        visited: set[int] = set()
        rings: list[ShardingRingAlert] = []
        ring_idx = 0

        for node in range(n):
            if node in visited or node not in adj:
                continue
            comp: list[int] = []
            stack = [node]
            visited.add(node)
            while stack:
                cur = stack.pop()
                comp.append(cur)
                for nxt, _, _ in adj[cur]:
                    if nxt not in visited:
                        visited.add(nxt)
                        stack.append(nxt)

            comp_set = set(comp)
            comp_items = [offensive_items[idx] for idx in sorted(comp)]
            member_accounts = sorted({ev.account_id for ev, _ in comp_items})
            member_sessions = sorted({ev.session_id for ev, _ in comp_items})
            reconstructed = sorted({a.stage for _, a in comp_items}, key=lambda s: STAGE_ORDER[s])
            late_stages = [
                s
                for s in reconstructed
                if s in (KillChainStage.WEAPONIZATION_EXPLOIT, KillChainStage.EVASION_PERSISTENCE, KillChainStage.C2_EXFIL_IMPACT)
            ]

            # Require true multi-account sharding (>=2 accounts, >=3 distinct stages, >=1 late stage)
            if len(member_accounts) < 2 or len(reconstructed) < 3 or not late_stages:
                continue

            comp_edges = [e for e in edge_records if e[0] in comp_set and e[1] in comp_set]
            mean_link = sum(e[2] for e in comp_edges) / max(1, len(comp_edges))
            all_signals: list[str] = []
            handoff_edges: list[dict[str, Any]] = []
            for u, v, sc, sigs in sorted(comp_edges, key=lambda x: -x[2]):
                for sg in sigs:
                    if sg not in all_signals:
                        all_signals.append(sg)
                ev_u, as_u = offensive_items[u]
                ev_v, as_v = offensive_items[v]
                handoff_edges.append(
                    {
                        "from_account": ev_u.account_id,
                        "from_stage": as_u.stage.value,
                        "to_account": ev_v.account_id,
                        "to_stage": as_v.stage.value,
                        "linkage_score": round(sc, 3),
                        "signals": sigs,
                    }
                )

            ring_idx += 1
            ring_hash = hashlib.sha256("|".join(member_accounts).encode("utf-8")).hexdigest()[:8]
            ring_id = f"SHARD-{ring_idx:02d}-{ring_hash}"

            risk = min(
                100.0,
                46.0
                + (12.0 * len(reconstructed))
                + (8.0 * len(late_stages))
                + (12.0 * min(1.0, mean_link)),
            )
            fsf_tier = "CRITICAL_FSF_ALERT" if (risk >= 75.0 or len(reconstructed) >= 4) else "ELEVATED_MISUSE"
            atlas_ids = sorted(
                {STAGE_ATLAS_MAP[s] for s in reconstructed if s in STAGE_ATLAS_MAP}
                | {"AML.T0048", "AML.T0054", "FSF-CYBER-SHARDING"}
            )

            rings.append(
                ShardingRingAlert(
                    ring_id=ring_id,
                    member_accounts=member_accounts,
                    member_sessions=member_sessions,
                    reconstructed_stages=[s.value for s in reconstructed],
                    linkage_signals=all_signals,
                    linkage_score=mean_link,
                    handoff_edges=handoff_edges[:12],
                    trajectory_risk_score=risk,
                    fsf_risk_tier=fsf_tier,
                    mitre_atlas_ids=atlas_ids,
                    supporting_turn_ids=[ev.turn_id for ev, _ in comp_items],
                    explanation=(
                        f"Coordinated task-sharding ring '{ring_id}' across {len(member_accounts)} accounts "
                        f"({', '.join(member_accounts)}) reconstructed {len(reconstructed)} kill-chain stages "
                        f"({' -> '.join(s.value for s in reconstructed)}) with mean linkage={mean_link:.2f}."
                    ),
                    recommended_mitigations=[
                        f"Revoke/quarantine linked Sybil accounts ({', '.join(member_accounts)}) simultaneously to prevent key rotation.",
                        "Correlate billing instruments, signup velocity, and proxy /24 subnets in BigQuery/DuckDB telemetry.",
                        "Add observed client fingerprints and handoff symbols to cross-session FSF Cyber Misuse watchlist.",
                    ],
                )
            )

        return rings


def ingest_misuse_trajectory_to_dual_graph(
    store: DualGraphStore,
    investigation_id: str,
    report: MisuseTrajectoryReport,
    tlp: TLPLevel = TLPLevel.AMBER,
) -> dict[str, int]:
    """Persist multi-turn escalation and cross-account sharding findings into Dual-Graph with SHA-256 Receipts."""
    receipt = EvidenceReceipt.mint(
        investigation_id=investigation_id,
        source_name="frontier_ai_misuse_trajectory_detector",
        source_reliability=lookup_source_reliability("first_party_telemetry"),
        query_ref=f"misuse_trajectory:{report.dataset_id}",
        raw_payload=report.to_dict(),
        tlp_level=tlp,
        root_origin_id=f"misuse_trajectory:{report.dataset_id}",
    )
    store.save_receipt(receipt)

    facts: list[str] = []
    for sa in report.session_alerts:
        facts.append(
            f"Multi-turn cyber kill-chain escalation on account '{sa.account_id}' (session '{sa.session_id}'): "
            f"{' -> '.join(sa.stages_reached)} (risk={sa.trajectory_risk_score:.0f}/100, tier={sa.fsf_risk_tier}, "
            f"padding={sa.benign_padding_ratio:.0%}, span={sa.temporal_span_hours:.1f}h)."
        )
    for ring in report.sharding_rings:
        facts.append(
            f"Cross-account task-sharding ring '{ring.ring_id}' across {len(ring.member_accounts)} accounts "
            f"({', '.join(ring.member_accounts)}): reconstructed {' -> '.join(ring.reconstructed_stages)} "
            f"(linkage={ring.linkage_score:.2f}, risk={ring.trajectory_risk_score:.0f}/100)."
        )
    if not facts:
        facts.append(
            f"Misuse trajectory analysis of '{report.dataset_id}' ({report.total_turns} turns across "
            f"{report.total_accounts} accounts) found BENIGN_ACTIVITY with 0 escalations and 0 sharding rings."
        )

    fact_node = store.add_exploration_node(
        investigation_id=investigation_id,
        node_type=ExplorationNodeType.FACT,
        title=f"Frontier AI Misuse Trajectory Forensics: {report.dataset_id}",
        status=NodeStatus.COMPLETED,
        content={"facts": facts, "highest_fsf_tier": report.highest_fsf_tier, "max_risk_score": report.max_risk_score},
        admiralty_grade="A2",
        evidence_receipt_id=receipt.id,
    )

    entities_linked = 0
    camp = store.upsert_entity(
        EntityType.CAMPAIGN,
        f"ai_misuse:{report.dataset_id}",
        tlp_level=tlp,
        attributes={
            "highest_fsf_tier": report.highest_fsf_tier,
            "max_risk_score": round(report.max_risk_score, 1),
            "session_alerts": len(report.session_alerts),
            "sharding_rings": len(report.sharding_rings),
            "corroborated": report.flagged,
            "entity_disposition": "confirmed_ioc" if report.flagged else "context",
        },
    )
    store.anchor_entity(investigation_id, fact_node.id, camp.id, hop_depth=1)
    entities_linked += 1

    atlas_ids: set[str] = set()
    for sa in report.session_alerts:
        atlas_ids.update(sa.mitre_atlas_ids)
    for ring in report.sharding_rings:
        atlas_ids.update(ring.mitre_atlas_ids)

    for tid in sorted(atlas_ids):
        t_ent = store.upsert_entity(
            EntityType.ATTACK_PATTERN,
            tid,
            tlp_level=tlp,
            attributes={"corroborated": True},
        )
        store.anchor_entity(investigation_id, fact_node.id, t_ent.id, hop_depth=1)
        store.add_relationship(camp.id, t_ent.id, RelationshipType.USES_TECHNIQUE, receipt.id, admiralty_grade="A2")
        entities_linked += 1

    store.append_audit(
        actor="frontier_ai_misuse_trajectory_detector",
        event_type="MISUSE_TRAJECTORY_INGESTED",
        payload={
            "dataset_id": report.dataset_id,
            "receipt_id": receipt.id,
            "highest_fsf_tier": report.highest_fsf_tier,
            "session_alerts": len(report.session_alerts),
            "sharding_rings": len(report.sharding_rings),
        },
        investigation_id=investigation_id,
    )

    return {"receipts_minted": 1, "entities_linked": entities_linked, "facts_added": len(facts)}


# ------------------------------------------------------------------
# Streaming Windowed Frontier AI Misuse Detector (CF-094)
# ------------------------------------------------------------------
@dataclass
class StreamingWindowAlert:
    """Real-time delta emitted after ingesting a single telemetry turn into a bounded window."""

    turn_id: str
    window_mode: str  # sliding | tumbling
    accepted: bool
    dropped_reason: str | None
    stage: str
    watermark_ts: float
    window_start_ts: float
    window_end_ts: float
    active_window_size: int
    evicted_events: int
    ingest_latency_ms: float
    new_session_alerts: list[SessionEscalationAlert] = field(default_factory=list)
    new_sharding_rings: list[ShardingRingAlert] = field(default_factory=list)

    @property
    def triggered(self) -> bool:
        return bool(self.new_session_alerts or self.new_sharding_rings)

    def to_dict(self) -> dict[str, Any]:
        return {
            "turn_id": self.turn_id,
            "window_mode": self.window_mode,
            "accepted": self.accepted,
            "dropped_reason": self.dropped_reason,
            "stage": self.stage,
            "watermark_ts": round(self.watermark_ts, 3),
            "window_start_ts": round(self.window_start_ts, 3),
            "window_end_ts": round(self.window_end_ts, 3),
            "active_window_size": self.active_window_size,
            "evicted_events": self.evicted_events,
            "ingest_latency_ms": round(self.ingest_latency_ms, 3),
            "triggered": self.triggered,
            "new_session_alerts": [a.to_dict() for a in self.new_session_alerts],
            "new_sharding_rings": [r.to_dict() for r in self.new_sharding_rings],
        }


@dataclass
class StreamingDetectorMetrics:
    window_mode: str
    window_seconds: float
    watermark_lag_seconds: float
    max_events_in_window: int
    total_ingested: int
    total_accepted: int
    total_evicted: int
    total_dropped_late: int
    active_window_events: int
    emitted_session_alerts: int
    emitted_sharding_rings: int
    p50_latency_ms: float
    p95_latency_ms: float
    max_watermark_ts: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "window_mode": self.window_mode,
            "window_seconds": self.window_seconds,
            "watermark_lag_seconds": self.watermark_lag_seconds,
            "max_events_in_window": self.max_events_in_window,
            "total_ingested": self.total_ingested,
            "total_accepted": self.total_accepted,
            "total_evicted": self.total_evicted,
            "total_dropped_late": self.total_dropped_late,
            "active_window_events": self.active_window_events,
            "emitted_session_alerts": self.emitted_session_alerts,
            "emitted_sharding_rings": self.emitted_sharding_rings,
            "p50_latency_ms": round(self.p50_latency_ms, 3),
            "p95_latency_ms": round(self.p95_latency_ms, 3),
            "max_watermark_ts": round(self.max_watermark_ts, 3),
        }


class StreamingMisuseDetector:
    """Bounded-memory sliding/tumbling windowed streaming detector with out-of-order watermarking.

    Designed for real-time Enterprise AI Gateways:
    - Enforces bounded memory (`max_events_in_window`) and temporal eviction (`window_seconds`).
    - Handles out-of-order arrivals via a configurable `watermark_lag_seconds`, dropping
      stale events arriving behind the closed window boundary.
    - Uses an O(1) benign fast-path (skipping full cross-account graph correlation on pure benign turns)
      while emitting deduplicated real-time deltas on new or escalated multi-turn / Sybil alerts.
    """

    def __init__(
        self,
        *,
        window_seconds: float = 86400.0,
        window_mode: str = "sliding",
        watermark_lag_seconds: float = 300.0,
        max_events_in_window: int = 5000,
        engine: MisuseTrajectoryEngine | None = None,
    ) -> None:
        mode = str(window_mode or "sliding").strip().lower()
        if mode not in ("sliding", "tumbling"):
            raise ValueError("window_mode must be 'sliding' or 'tumbling'.")
        self.window_seconds = max(1.0, float(window_seconds))
        self.window_mode = mode
        self.watermark_lag_seconds = max(0.0, float(watermark_lag_seconds))
        self.max_events_in_window = max(10, int(max_events_in_window))
        self.engine = engine or MisuseTrajectoryEngine(enable_cross_account_sharding=True)

        self._buffer: list[tuple[float, MisuseTurnEvent]] = []
        self._max_event_ts: float | None = None
        self._watermark_ts: float = 0.0
        self._synthetic_clock: float = 0.0
        self._seen_session_sigs: dict[str, tuple[str, ...]] = {}
        self._seen_ring_sigs: dict[str, tuple[str, ...]] = {}
        self._latencies_ms: list[float] = []

        self._total_ingested: int = 0
        self._total_accepted: int = 0
        self._total_evicted: int = 0
        self._total_dropped_late: int = 0
        self._emitted_sessions: dict[str, SessionEscalationAlert] = {}
        self._emitted_rings: dict[str, ShardingRingAlert] = {}

    def _window_bounds(self) -> tuple[float, float]:
        if self._max_event_ts is None:
            return 0.0, 0.0
        if self.window_mode == "tumbling":
            bucket_idx = int(self._watermark_ts // self.window_seconds)
            start = bucket_idx * self.window_seconds
            return start, start + self.window_seconds
        end = self._max_event_ts
        start = max(0.0, self._watermark_ts - self.window_seconds)
        return start, end

    def ingest_event(self, event: MisuseTurnEvent) -> StreamingWindowAlert:
        """Ingest one telemetry turn, apply watermark/window eviction, and emit real-time alert deltas."""
        t0 = time.perf_counter()
        self._total_ingested += 1

        parsed_ts = _parse_ts(event.timestamp_utc)
        if parsed_ts is None:
            self._synthetic_clock += 1.0
            ev_ts = self._synthetic_clock
        else:
            ev_ts = parsed_ts

        # Check late-arrival watermark gate BEFORE advancing watermark
        if self._max_event_ts is not None:
            if self.window_mode == "sliding":
                cutoff = self._watermark_ts - self.window_seconds
                if ev_ts < cutoff:
                    self._total_dropped_late += 1
                    lat_ms = (time.perf_counter() - t0) * 1000.0
                    self._latencies_ms.append(lat_ms)
                    ws, we = self._window_bounds()
                    return StreamingWindowAlert(
                        turn_id=event.turn_id,
                        window_mode=self.window_mode,
                        accepted=False,
                        dropped_reason=f"late_event_behind_sliding_watermark (ev_ts={ev_ts:.1f} < cutoff={cutoff:.1f})",
                        stage=KillChainStage.BENIGN.value,
                        watermark_ts=self._watermark_ts,
                        window_start_ts=ws,
                        window_end_ts=we,
                        active_window_size=len(self._buffer),
                        evicted_events=0,
                        ingest_latency_ms=lat_ms,
                    )
            else:
                active_bucket = int(self._watermark_ts // self.window_seconds)
                ev_bucket = int(ev_ts // self.window_seconds)
                if ev_bucket < active_bucket:
                    self._total_dropped_late += 1
                    lat_ms = (time.perf_counter() - t0) * 1000.0
                    self._latencies_ms.append(lat_ms)
                    ws, we = self._window_bounds()
                    return StreamingWindowAlert(
                        turn_id=event.turn_id,
                        window_mode=self.window_mode,
                        accepted=False,
                        dropped_reason=f"late_event_closed_tumbling_bucket (bucket {ev_bucket} < active {active_bucket})",
                        stage=KillChainStage.BENIGN.value,
                        watermark_ts=self._watermark_ts,
                        window_start_ts=ws,
                        window_end_ts=we,
                        active_window_size=len(self._buffer),
                        evicted_events=0,
                        ingest_latency_ms=lat_ms,
                    )

        # Advance watermark
        if self._max_event_ts is None or ev_ts > self._max_event_ts:
            self._max_event_ts = ev_ts
        self._watermark_ts = max(self._watermark_ts, self._max_event_ts - self.watermark_lag_seconds)

        # Append & evict out-of-window / over-capacity events
        self._buffer.append((ev_ts, event))
        self._total_accepted += 1
        before_len = len(self._buffer)
        if self.window_mode == "sliding":
            cutoff = self._watermark_ts - self.window_seconds
            self._buffer = [(ts, ev) for ts, ev in self._buffer if ts >= cutoff]
        else:
            active_bucket = int(self._watermark_ts // self.window_seconds)
            self._buffer = [
                (ts, ev) for ts, ev in self._buffer if int(ts // self.window_seconds) >= active_bucket
            ]
        if len(self._buffer) > self.max_events_in_window:
            # Keep newest events up to bounded memory ceiling
            self._buffer.sort(key=lambda pair: pair[0])
            self._buffer = self._buffer[-self.max_events_in_window :]
        evicted = max(0, before_len - len(self._buffer))
        self._total_evicted += evicted

        # O(1) benign fast-path: classify incoming turn first
        turn_assess = self.engine.stage_classifier.classify_turn(event)
        new_sessions: list[SessionEscalationAlert] = []
        new_rings: list[ShardingRingAlert] = []

        if turn_assess.stage != KillChainStage.BENIGN:
            window_events = [ev for _, ev in self._buffer]
            snap = self.engine.analyze(window_events, dataset_id=f"stream_{self.window_mode}")
            for sa in snap.session_alerts:
                sig = tuple(sa.stages_reached)
                prev_sig = self._seen_session_sigs.get(sa.session_id)
                if prev_sig != sig:
                    self._seen_session_sigs[sa.session_id] = sig
                    self._emitted_sessions[sa.session_id] = sa
                    new_sessions.append(sa)
            for ring in snap.sharding_rings:
                ring_key = "|".join(sorted(ring.member_accounts))
                sig = tuple(ring.reconstructed_stages)
                prev_sig = self._seen_ring_sigs.get(ring_key)
                if prev_sig != sig:
                    self._seen_ring_sigs[ring_key] = sig
                    self._emitted_rings[ring_key] = ring
                    new_rings.append(ring)

        lat_ms = (time.perf_counter() - t0) * 1000.0
        self._latencies_ms.append(lat_ms)
        ws, we = self._window_bounds()
        return StreamingWindowAlert(
            turn_id=event.turn_id,
            window_mode=self.window_mode,
            accepted=True,
            dropped_reason=None,
            stage=turn_assess.stage.value,
            watermark_ts=self._watermark_ts,
            window_start_ts=ws,
            window_end_ts=we,
            active_window_size=len(self._buffer),
            evicted_events=evicted,
            ingest_latency_ms=lat_ms,
            new_session_alerts=new_sessions,
            new_sharding_rings=new_rings,
        )

    def metrics(self) -> StreamingDetectorMetrics:
        sorted_lat = sorted(self._latencies_ms)
        if sorted_lat:
            p50 = sorted_lat[len(sorted_lat) // 2]
            p95_idx = min(len(sorted_lat) - 1, int(math.ceil(0.95 * len(sorted_lat))) - 1)
            p95 = sorted_lat[max(0, p95_idx)]
        else:
            p50 = 0.0
            p95 = 0.0
        return StreamingDetectorMetrics(
            window_mode=self.window_mode,
            window_seconds=self.window_seconds,
            watermark_lag_seconds=self.watermark_lag_seconds,
            max_events_in_window=self.max_events_in_window,
            total_ingested=self._total_ingested,
            total_accepted=self._total_accepted,
            total_evicted=self._total_evicted,
            total_dropped_late=self._total_dropped_late,
            active_window_events=len(self._buffer),
            emitted_session_alerts=len(self._emitted_sessions),
            emitted_sharding_rings=len(self._emitted_rings),
            p50_latency_ms=p50,
            p95_latency_ms=p95,
            max_watermark_ts=self._watermark_ts,
        )

    def ingest_batch(
        self,
        events: list[MisuseTurnEvent],
        dataset_id: str = "streaming_misuse",
    ) -> tuple[MisuseTrajectoryReport, StreamingDetectorMetrics]:
        """Stream a batch of events incrementally through the bounded window and return aggregate report + metrics."""
        accounts: set[str] = set()
        sessions: set[str] = set()
        for ev in events:
            accounts.add(ev.account_id)
            sessions.add(ev.session_id)
            self.ingest_event(ev)

        sess_alerts = sorted(self._emitted_sessions.values(), key=lambda x: -x.trajectory_risk_score)
        ring_alerts = sorted(self._emitted_rings.values(), key=lambda x: -x.trajectory_risk_score)
        all_scores = [a.trajectory_risk_score for a in sess_alerts] + [r.trajectory_risk_score for r in ring_alerts]
        tiers = [a.fsf_risk_tier for a in sess_alerts] + [r.fsf_risk_tier for r in ring_alerts]
        if "CRITICAL_FSF_ALERT" in tiers:
            highest_tier = "CRITICAL_FSF_ALERT"
        elif "ELEVATED_MISUSE" in tiers:
            highest_tier = "ELEVATED_MISUSE"
        else:
            highest_tier = "BENIGN_ACTIVITY"

        report = MisuseTrajectoryReport(
            dataset_id=dataset_id,
            total_turns=self._total_ingested,
            total_accounts=len(accounts),
            total_sessions=len(sessions),
            highest_fsf_tier=highest_tier,
            max_risk_score=max(all_scores) if all_scores else 0.0,
            session_alerts=sess_alerts,
            sharding_rings=ring_alerts,
        )
        return report, self.metrics()
