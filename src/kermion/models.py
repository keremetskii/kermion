"""Core domain models for the Kermion Dual-Graph CTI engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Any
import uuid


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def new_id() -> str:
    return str(uuid.uuid4())


def canonical_json_sha256(payload: Any) -> str:
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


class EntityType(str, Enum):
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    SHA256 = "sha256"
    ASN = "asn"
    CERTIFICATE = "certificate"
    FAVICON_HASH = "favicon_hash"
    JA4_FINGERPRINT = "ja4_fingerprint"
    CVE = "cve"
    TELEGRAM_BOT = "telegram_bot"
    DISCORD_WEBHOOK = "discord_webhook"
    EMAIL = "email"
    ATTACK_PATTERN = "attack_pattern"
    INTRUSION_SET = "intrusion_set"
    CAMPAIGN = "campaign"
    MALWARE = "malware"
    CPE = "cpe"
    CRYPTO_WALLET = "crypto_wallet"


class RelationshipType(str, Enum):
    RESOLVES_TO = "resolves_to"
    HOSTED_ON_ASN = "hosted_on_asn"
    USES_CERTIFICATE = "uses_certificate"
    HAS_SUBDOMAIN = "has_subdomain"
    USES_FAVICON = "uses_favicon"
    USES_JA4 = "uses_ja4"
    EXPOSES_CPE = "exposes_cpe"
    AFFECTED_BY_CVE = "affected_by_cve"
    EXFILTRATES_TO = "exfiltrates_to"
    COMMUNICATES_WITH = "communicates_with"
    USES_TECHNIQUE = "uses_technique"
    POSSIBLE_ALIAS_OF = "possible_alias_of"
    OVERLAPS_WITH = "overlaps_with"
    ASSOCIATED_WITH = "associated_with"
    REGISTERED_WITH_NS = "registered_with_ns"


class TLPLevel(str, Enum):
    CLEAR = "CLEAR"
    GREEN = "GREEN"
    AMBER = "AMBER"
    AMBER_STRICT = "AMBER+STRICT"
    RED = "RED"


class PAPMode(str, Enum):
    PASSIVE_ONLY = "PASSIVE_ONLY"
    HITL_ACTIVE = "HITL_ACTIVE"


class HygieneAction(str, Enum):
    ALLOW = "allow"
    REROUTE = "reroute"
    BLOCK = "block"


class ExplorationNodeType(str, Enum):
    GOAL = "goal"
    INTENT = "intent"
    FACT = "fact"
    CLAIM = "claim"
    HYPOTHESIS = "hypothesis"
    HINT = "hint"
    CONSTRAINT = "constraint"
    HYGIENE_BLOCK = "hygiene_block"


class NodeStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    BLOCKED = "blocked"
    SKIPPED = "skipped"


class ICD203Likelihood(str, Enum):
    REMOTE = "Remote (1-5%)"
    VERY_UNLIKELY = "Very Unlikely (5-20%)"
    UNLIKELY = "Unlikely (20-45%)"
    EVEN_CHANCE = "Roughly Even Chance (45-55%)"
    LIKELY = "Likely (55-80%)"
    VERY_LIKELY = "Very Likely (80-95%)"
    ALMOST_CERTAIN = "Almost Certainly (95-99%)"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"


class AnalyticConfidence(str, Enum):
    LOW = "Low"
    MODERATE = "Moderate"
    HIGH = "High"
    ABSTAINED = "Abstained"


class ACHRating(str, Enum):
    CC = "CC"          # Strongly consistent
    C = "C"            # Consistent
    N = "N"            # Neutral / N/A
    I = "I"            # Inconsistent
    II = "II"          # Strongly inconsistent
    ABSENT_I = "ABSENT_I"  # "Dog that didn't bark" — expected evidence absent


def normalize_entity_value(entity_type: EntityType, value: str) -> str:
    """Backend-enforced deterministic entity canonicalization (prevents LLM graph dupes)."""
    cleaned = value.strip()
    if entity_type == EntityType.DOMAIN:
        cleaned = cleaned.lower().rstrip(".")
        if cleaned.startswith("*."):
            cleaned = cleaned[2:]
        return cleaned
    if entity_type == EntityType.IP:
        return cleaned.lower()
    if entity_type == EntityType.ASN:
        up = cleaned.upper()
        if up.startswith("AS"):
            return up
        return f"AS{up}"
    if entity_type in (EntityType.CVE, EntityType.ATTACK_PATTERN):
        return cleaned.upper()
    if entity_type == EntityType.SHA256:
        return cleaned.lower()
    if entity_type == EntityType.EMAIL:
        return cleaned.lower()
    return cleaned


@dataclass
class PivotHygieneVerdict:
    action: HygieneAction
    pivot_quality_score: int  # 0..100
    category: str
    reason: str
    reroute_suggestions: list[str] = field(default_factory=list)
    matched_rule: str | None = None


@dataclass
class EvidenceReceipt:
    id: str
    investigation_id: str
    source_name: str
    source_reliability: str  # A..F
    root_origin_id: str      # canonical root origin key to block circular reporting
    query_ref: str
    content_sha256: str
    raw_payload: Any
    tlp_level: TLPLevel = TLPLevel.CLEAR
    tainted_untrusted: bool = False
    prompt_injection_hit: bool = False
    collected_at: str = field(default_factory=utcnow_iso)

    @classmethod
    def mint(
        cls,
        investigation_id: str,
        source_name: str,
        source_reliability: str,
        query_ref: str,
        raw_payload: Any,
        tlp_level: TLPLevel = TLPLevel.CLEAR,
        root_origin_id: str | None = None,
        tainted_untrusted: bool = False,
        prompt_injection_hit: bool = False,
    ) -> "EvidenceReceipt":
        digest = canonical_json_sha256(raw_payload)
        return cls(
            id=new_id(),
            investigation_id=investigation_id,
            source_name=source_name,
            source_reliability=source_reliability.upper(),
            root_origin_id=root_origin_id or f"{source_name}:{digest[:16]}",
            query_ref=query_ref,
            content_sha256=digest,
            raw_payload=raw_payload,
            tlp_level=tlp_level,
            tainted_untrusted=tainted_untrusted,
            prompt_injection_hit=prompt_injection_hit,
        )


@dataclass
class EntityRecord:
    id: str
    entity_type: EntityType
    canonical_value: str
    display_label: str
    tlp_level: TLPLevel = TLPLevel.CLEAR
    pivot_quality_score: int = 100
    hygiene_status: HygieneAction = HygieneAction.ALLOW
    hygiene_reason: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    valid_from: str = field(default_factory=utcnow_iso)
    valid_to: str | None = None
    first_observed_at: str = field(default_factory=utcnow_iso)
    last_observed_at: str = field(default_factory=utcnow_iso)


@dataclass
class RelationshipRecord:
    id: str
    source_entity_id: str
    target_entity_id: str
    rel_type: RelationshipType
    evidence_receipt_id: str
    confidence: int = 70
    admiralty_grade: str = "B2"
    campaign_note: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    observed_at: str = field(default_factory=utcnow_iso)


@dataclass
class ExplorationNode:
    id: str
    investigation_id: str
    node_type: ExplorationNodeType
    title: str
    status: NodeStatus = NodeStatus.PENDING
    priority: int = 50
    hop_depth: int = 0
    content: dict[str, Any] = field(default_factory=dict)
    admiralty_grade: str | None = None
    icd203_likelihood: str | None = None
    analytic_confidence: str | None = None
    evidence_receipt_id: str | None = None
    created_at: str = field(default_factory=utcnow_iso)
    updated_at: str = field(default_factory=utcnow_iso)


@dataclass
class Investigation:
    id: str
    title: str
    objective: str
    seed_type: EntityType
    seed_value: str
    tlp_level: TLPLevel = TLPLevel.CLEAR
    pap_mode: PAPMode = PAPMode.PASSIVE_ONLY
    status: str = "running"
    max_hops: int = 2
    max_intents: int = 40
    intents_executed: int = 0
    created_at: str = field(default_factory=utcnow_iso)
    updated_at: str = field(default_factory=utcnow_iso)


@dataclass
class ConnectorResult:
    source_name: str
    query_ref: str
    raw_payload: Any
    entities: list[tuple[EntityType, str, dict[str, Any]]] = field(default_factory=list)
    relationships: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = field(
        default_factory=list
    )
    facts: list[str] = field(default_factory=list)
    root_origin_id: str | None = None
    tainted_untrusted: bool = False
    prompt_injection_hit: bool = False
