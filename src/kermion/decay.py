"""Deterministic IOC Decay, Aging & Sighting Engine (CF-084).

Solves Operational Pain Point P4 (IOC Staleness & Ghost SIEM Alerts):
  - Ephemeral VPS/cloud IPs and phishing URLs rot within days; leaving them on firewall/SIEM
    blocklists forever causes false-positive storms when cloud providers reassign IPs.
  - Conversely, SHA-256 hashes decay slowly (365d half-life), and behavioral MITRE ATT&CK /
    ATLAS TTPs, malware families, and intrusion sets NEVER decay out of historical lineage.
  - Positive sightings deterministically refresh an indicator's decay anchor and `valid_until` TTL.
  - Analyst `false_positive` sightings trigger **instant revocation** (`score=0.0`,
    `status="revoked_fp"`, excluded from all active blocklists & TIP `to_ids` pushes) without
    deleting immutable historical receipts or audit trails — and automated feeds cannot silently
    resurrect a revoked false positive unless an analyst explicitly records `reconfirm`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import math
from typing import Any

from .hygiene import is_commercial_vps_asn
from .models import EntityRecord, EntityType, HygieneAction, normalize_entity_value, utcnow_iso
from .storage import DualGraphStore


VALID_SIGHTING_TYPES = frozenset({"positive", "false_positive", "expiration", "reconfirm"})

# Entity types representing enduring adversary tradecraft/knowledge that never decay out of lineage.
NON_DECAYING_TYPES = frozenset(
    {
        EntityType.ATTACK_PATTERN,
        EntityType.INTRUSION_SET,
        EntityType.CAMPAIGN,
        EntityType.MALWARE,
    }
)


@dataclass(frozen=True)
class DecayCurveProfile:
    profile_id: str
    half_life_days: float | None  # None => infinite / no temporal decay
    ttl_days: int | None          # None => no automatic valid_until expiration
    revoke_threshold: float       # Score below this transitions status -> "expired"
    rationale: str


DECAY_PROFILES: dict[str, DecayCurveProfile] = {
    "ephemeral_vps_ip": DecayCurveProfile(
        profile_id="ephemeral_vps_ip",
        half_life_days=7.0,
        ttl_days=14,
        revoke_threshold=25.0,
        rationale="Multi-tenant cloud/VPS/ORB IPs rotate rapidly; fast 7-day half-life prevents ghost SIEM alerts.",
    ),
    "ipv4_or_ipv6": DecayCurveProfile(
        profile_id="ipv4_or_ipv6",
        half_life_days=14.0,
        ttl_days=30,
        revoke_threshold=25.0,
        rationale="Standard routed IP indicators decay with 14-day half-life unless refreshed by new sightings.",
    ),
    "url": DecayCurveProfile(
        profile_id="url",
        half_life_days=7.0,
        ttl_days=14,
        revoke_threshold=25.0,
        rationale="Phishing/payload staging URLs are short-lived and frequently taken down or repurposed.",
    ),
    "domain": DecayCurveProfile(
        profile_id="domain",
        half_life_days=30.0,
        ttl_days=60,
        revoke_threshold=25.0,
        rationale="Registered adversary domains persist longer than IPs (30-day half-life, 60-day default TTL).",
    ),
    "fingerprint_or_cert": DecayCurveProfile(
        profile_id="fingerprint_or_cert",
        half_life_days=45.0,
        ttl_days=90,
        revoke_threshold=25.0,
        rationale="TLS certificates, JA4/JARM, and favicon hashes remain stable across multi-week campaigns.",
    ),
    "exfil_or_contact": DecayCurveProfile(
        profile_id="exfil_or_contact",
        half_life_days=60.0,
        ttl_days=120,
        revoke_threshold=25.0,
        rationale="Telegram bots, Discord webhooks, emails, and crypto wallets remain operationally relevant for months.",
    ),
    "infra_or_vuln_context": DecayCurveProfile(
        profile_id="infra_or_vuln_context",
        half_life_days=180.0,
        ttl_days=365,
        revoke_threshold=20.0,
        rationale="CVEs, CPEs, and ASNs age slowly over multi-quarter vulnerability remediation cycles.",
    ),
    "sha256_hash": DecayCurveProfile(
        profile_id="sha256_hash",
        half_life_days=365.0,
        ttl_days=730,
        revoke_threshold=20.0,
        rationale="Cryptographic file hashes uniquely identify malware payloads with a 365-day half-life.",
    ),
    "behavioral_persistent": DecayCurveProfile(
        profile_id="behavioral_persistent",
        half_life_days=None,
        ttl_days=None,
        revoke_threshold=0.0,
        rationale="ATT&CK/ATLAS TTPs, malware families, and intrusion sets represent enduring tradecraft (infinite TTL).",
    ),
}


def parse_utc_iso(ts: str | None, fallback: datetime | None = None) -> datetime:
    """Parse an ISO-8601 UTC timestamp deterministically (Python 3.11+ safe)."""
    if ts:
        raw = str(ts).strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(raw)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except ValueError:
            pass
    return fallback or datetime.now(timezone.utc)


def select_decay_profile(entity: EntityRecord) -> DecayCurveProfile:
    """Deterministically assign an IOC decay curve based on entity type and infrastructure context."""
    et = entity.entity_type
    if et in NON_DECAYING_TYPES:
        return DECAY_PROFILES["behavioral_persistent"]
    if et == EntityType.SHA256:
        return DECAY_PROFILES["sha256_hash"]
    if et == EntityType.URL:
        return DECAY_PROFILES["url"]
    if et == EntityType.DOMAIN:
        return DECAY_PROFILES["domain"]
    if et in (EntityType.CERTIFICATE, EntityType.JA4_FINGERPRINT, EntityType.FAVICON_HASH):
        return DECAY_PROFILES["fingerprint_or_cert"]
    if et in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK, EntityType.EMAIL, EntityType.CRYPTO_WALLET):
        return DECAY_PROFILES["exfil_or_contact"]
    if et in (EntityType.ASN, EntityType.CVE, EntityType.CPE):
        return DECAY_PROFILES["infra_or_vuln_context"]
    if et == EntityType.IP:
        attrs = entity.attributes or {}
        asn = str(attrs.get("asn") or attrs.get("as_number") or "")
        org = str(attrs.get("org") or attrs.get("shodan_org") or attrs.get("as_owner") or "")
        reason = str(entity.hygiene_reason or "").lower()
        tags = " ".join(str(x).lower() for x in (attrs.get("tags") or [])) if isinstance(attrs.get("tags"), list) else ""
        if (
            is_commercial_vps_asn(asn=asn, org=org)
            or bool(attrs.get("ephemeral_vps"))
            or any(k in reason for k in ("vps", "cloud", "orb", "residential", "shared"))
            or any(k in tags for k in ("vps", "cloud", "ephemeral", "orb"))
        ):
            return DECAY_PROFILES["ephemeral_vps_ip"]
        return DECAY_PROFILES["ipv4_or_ipv6"]
    return DECAY_PROFILES["domain"]


@dataclass
class EntityDecayAssessment:
    entity_id: str
    entity_type: str
    canonical_value: str
    profile_id: str
    half_life_days: float | None
    base_score: float
    decay_score: float
    status: str  # active | persistent | expired | revoked_fp | hygiene_excluded
    active_for_blocking: bool
    is_confirmed_ioc: bool
    hygiene_status: str
    anchor_utc: str
    valid_until: str | None
    age_days: float
    positive_sightings: int
    false_positive_sightings: int
    revocation_reason: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "entity_type": self.entity_type,
            "canonical_value": self.canonical_value,
            "profile_id": self.profile_id,
            "half_life_days": self.half_life_days,
            "base_score": round(self.base_score, 2),
            "decay_score": round(self.decay_score, 2),
            "status": self.status,
            "active_for_blocking": self.active_for_blocking,
            "is_confirmed_ioc": self.is_confirmed_ioc,
            "hygiene_status": self.hygiene_status,
            "anchor_utc": self.anchor_utc,
            "valid_until": self.valid_until,
            "age_days": round(self.age_days, 2),
            "positive_sightings": self.positive_sightings,
            "false_positive_sightings": self.false_positive_sightings,
            "revocation_reason": self.revocation_reason,
        }


@dataclass
class DecayWatchlistReport:
    investigation_id: str
    evaluated_at_utc: str
    min_score: float
    active_only: bool
    total_entities: int
    active_blocklist_count: int
    persistent_ttp_count: int
    expired_count: int
    revoked_fp_count: int
    hygiene_excluded_count: int
    active_indicators: list[EntityDecayAssessment] = field(default_factory=list)
    persistent_knowledge: list[EntityDecayAssessment] = field(default_factory=list)
    suppressed_expired: list[EntityDecayAssessment] = field(default_factory=list)
    suppressed_revoked_fp: list[EntityDecayAssessment] = field(default_factory=list)
    suppressed_hygiene: list[EntityDecayAssessment] = field(default_factory=list)
    all_assessments: list[EntityDecayAssessment] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "investigation_id": self.investigation_id,
            "evaluated_at_utc": self.evaluated_at_utc,
            "min_score": self.min_score,
            "active_only": self.active_only,
            "counts": {
                "total_entities": self.total_entities,
                "active_blocklist": self.active_blocklist_count,
                "persistent_knowledge": self.persistent_ttp_count,
                "expired": self.expired_count,
                "revoked_fp": self.revoked_fp_count,
                "hygiene_excluded": self.hygiene_excluded_count,
            },
            "active_indicators": [a.to_dict() for a in self.active_indicators],
            "persistent_knowledge": [a.to_dict() for a in self.persistent_knowledge],
            "suppressed_expired": [a.to_dict() for a in self.suppressed_expired],
            "suppressed_revoked_fp": [a.to_dict() for a in self.suppressed_revoked_fp],
            "suppressed_hygiene": [a.to_dict() for a in self.suppressed_hygiene],
        }

    def to_siem_csv(self) -> str:
        """Render active decay-gated blockable indicators as a clean SIEM watchlist CSV."""
        lines = ["entity_type,indicator,decay_score,profile,valid_until,positive_sightings"]
        for item in self.active_indicators:
            vu = item.valid_until or ""
            val = item.canonical_value.replace('"', '""')
            lines.append(
                f'{item.entity_type},"{val}",{round(item.decay_score, 1)},{item.profile_id},{vu},{item.positive_sightings}'
            )
        return "\n".join(lines) + "\n"


class IOCDecayEngine:
    """Deterministic IOC aging, TTL computation, sighting refresh, and FP revocation engine."""

    @staticmethod
    def is_confirmed_ioc(entity: EntityRecord) -> bool:
        attrs = entity.attributes or {}
        if attrs.get("corroborated") is True or attrs.get("entity_disposition") == "confirmed_ioc":
            return True
        if attrs.get("entity_disposition") == "hunting_lead":
            if int(attrs.get("vt_malicious", 0) or 0) > 0 or int(attrs.get("otx_pulse_count", 0) or 0) > 0:
                return True
            return False
        # Default for clean seed/direct entities without explicit hunting_lead demotion
        return True

    def evaluate_entity(
        self,
        entity: EntityRecord,
        sightings: list[dict[str, Any]] | None = None,
        *,
        as_of_utc: datetime | None = None,
        min_blocking_score: float = 60.0,
    ) -> EntityDecayAssessment:
        """Deterministically evaluate decay score, valid_until TTL, and revocation state."""
        now = as_of_utc.astimezone(timezone.utc) if as_of_utc is not None else datetime.now(timezone.utc)
        profile = select_decay_profile(entity)
        sight_list = list(sightings or [])
        confirmed = self.is_confirmed_ioc(entity)

        # Separate sighting classes chronologically
        pos_sights: list[tuple[datetime, dict[str, Any]]] = []
        fp_sights: list[tuple[datetime, dict[str, Any]]] = []
        exp_sights: list[tuple[datetime, dict[str, Any]]] = []
        reconf_sights: list[tuple[datetime, dict[str, Any]]] = []

        for s in sight_list:
            stype = str(s.get("sighting_type") or "positive").strip().lower()
            sdt = parse_utc_iso(s.get("observed_at") or s.get("recorded_at"), fallback=now)
            if stype == "false_positive":
                fp_sights.append((sdt, s))
            elif stype == "expiration":
                exp_sights.append((sdt, s))
            elif stype == "reconfirm":
                reconf_sights.append((sdt, s))
                pos_sights.append((sdt, s))
            else:
                pos_sights.append((sdt, s))

        # Anchor starts at last_observed_at, refreshed forward by any positive/reconfirm sighting
        anchor_dt = parse_utc_iso(entity.last_observed_at or entity.first_observed_at, fallback=now)
        for sdt, _ in pos_sights:
            if sdt > anchor_dt:
                anchor_dt = sdt

        # Base score starts at 100.0 for confirmed hygiene-ALLOW IOCs (so S(T_half) == 50.0 exactly),
        # capped at 65.0 for uncorroborated hunting_leads, and bounded by low PQS (<70) when flagged noisy.
        pqs = float(max(0, min(100, int(entity.pivot_quality_score))))
        if entity.entity_type in NON_DECAYING_TYPES:
            base_score = 100.0
        elif confirmed:
            base_score = 100.0 if pqs >= 70.0 else pqs
        else:
            base_score = min(65.0, pqs)
        distinct_pos_sources = {str(s.get("source_name") or "unknown").lower() for _, s in pos_sights}
        corrob_bonus = min(15.0, 5.0 * len(distinct_pos_sources))
        effective_base = min(100.0, base_score + corrob_bonus)

        # 1. Check analyst False-Positive revocation (takes precedence over automated feeds!)
        # Only an explicit `reconfirm` sighting strictly newer than the latest FP can lift FP revocation.
        if fp_sights:
            fp_sights.sort(key=lambda x: x[0])
            latest_fp_dt, latest_fp = fp_sights[-1]
            latest_reconf_dt = max((dt for dt, _ in reconf_sights), default=None)
            if latest_reconf_dt is None or latest_reconf_dt <= latest_fp_dt:
                reason = str(latest_fp.get("note") or "Revoked by analyst false-positive sighting.")
                return EntityDecayAssessment(
                    entity_id=entity.id,
                    entity_type=entity.entity_type.value,
                    canonical_value=entity.canonical_value,
                    profile_id=profile.profile_id,
                    half_life_days=profile.half_life_days,
                    base_score=effective_base,
                    decay_score=0.0,
                    status="revoked_fp",
                    active_for_blocking=False,
                    is_confirmed_ioc=confirmed,
                    hygiene_status=entity.hygiene_status.value,
                    anchor_utc=anchor_dt.isoformat(),
                    valid_until=latest_fp_dt.isoformat(),
                    age_days=max(0.0, (now - anchor_dt).total_seconds() / 86400.0),
                    positive_sightings=len(pos_sights),
                    false_positive_sightings=len(fp_sights),
                    revocation_reason=reason,
                )

        # 2. Check explicit expiration sighting (unless refreshed by a strictly newer positive sighting)
        if exp_sights:
            exp_sights.sort(key=lambda x: x[0])
            latest_exp_dt, latest_exp = exp_sights[-1]
            latest_pos_dt = max((dt for dt, _ in pos_sights), default=None)
            if latest_pos_dt is None or latest_pos_dt <= latest_exp_dt:
                return EntityDecayAssessment(
                    entity_id=entity.id,
                    entity_type=entity.entity_type.value,
                    canonical_value=entity.canonical_value,
                    profile_id=profile.profile_id,
                    half_life_days=profile.half_life_days,
                    base_score=effective_base,
                    decay_score=0.0,
                    status="expired",
                    active_for_blocking=False,
                    is_confirmed_ioc=confirmed,
                    hygiene_status=entity.hygiene_status.value,
                    anchor_utc=anchor_dt.isoformat(),
                    valid_until=latest_exp_dt.isoformat(),
                    age_days=max(0.0, (now - anchor_dt).total_seconds() / 86400.0),
                    positive_sightings=len(pos_sights),
                    false_positive_sightings=len(fp_sights),
                    revocation_reason=str(latest_exp.get("note") or "Explicitly expired via sighting."),
                )

        # 3. Pivot Hygiene exclusion check (CDNs/sinkholes/parking/RFC1918 never enter blocklists)
        age_days = max(0.0, (now - anchor_dt).total_seconds() / 86400.0)
        if entity.hygiene_status != HygieneAction.ALLOW:
            return EntityDecayAssessment(
                entity_id=entity.id,
                entity_type=entity.entity_type.value,
                canonical_value=entity.canonical_value,
                profile_id=profile.profile_id,
                half_life_days=profile.half_life_days,
                base_score=effective_base,
                decay_score=0.0,
                status="hygiene_excluded",
                active_for_blocking=False,
                is_confirmed_ioc=confirmed,
                hygiene_status=entity.hygiene_status.value,
                anchor_utc=anchor_dt.isoformat(),
                valid_until=None,
                age_days=age_days,
                positive_sightings=len(pos_sights),
                false_positive_sightings=len(fp_sights),
                revocation_reason=entity.hygiene_reason or f"Excluded by Pivot Hygiene ({entity.hygiene_status.value}).",
            )

        # 4. Non-decaying behavioral/strategic knowledge (TTPs, malware families, intrusion sets)
        if profile.half_life_days is None:
            return EntityDecayAssessment(
                entity_id=entity.id,
                entity_type=entity.entity_type.value,
                canonical_value=entity.canonical_value,
                profile_id=profile.profile_id,
                half_life_days=None,
                base_score=effective_base,
                decay_score=effective_base,
                status="persistent",
                active_for_blocking=False,  # Strategic knowledge, not a firewall IP/domain blocklist entry
                is_confirmed_ioc=confirmed,
                hygiene_status=entity.hygiene_status.value,
                anchor_utc=anchor_dt.isoformat(),
                valid_until=None,
                age_days=age_days,
                positive_sightings=len(pos_sights),
                false_positive_sightings=len(fp_sights),
            )

        # 5. Exponential half-life decay curve: S(t) = S0 * 0.5^(t / T_half)
        decay_factor = math.pow(0.5, age_days / profile.half_life_days)
        score = round(effective_base * decay_factor, 2)

        # Explicit valid_to on entity or computed TTL from anchor
        ttl_dt = anchor_dt + timedelta(days=int(profile.ttl_days or 30))
        if entity.valid_to:
            explicit_vt = parse_utc_iso(entity.valid_to, fallback=ttl_dt)
            if not pos_sights and explicit_vt < ttl_dt:
                ttl_dt = explicit_vt

        expired = (score < profile.revoke_threshold) or (now > ttl_dt)
        status = "expired" if expired else "active"
        active_for_blocking = (not expired) and confirmed and (score >= float(min_blocking_score))

        return EntityDecayAssessment(
            entity_id=entity.id,
            entity_type=entity.entity_type.value,
            canonical_value=entity.canonical_value,
            profile_id=profile.profile_id,
            half_life_days=profile.half_life_days,
            base_score=effective_base,
            decay_score=score,
            status=status,
            active_for_blocking=active_for_blocking,
            is_confirmed_ioc=confirmed,
            hygiene_status=entity.hygiene_status.value,
            anchor_utc=anchor_dt.isoformat(),
            valid_until=ttl_dt.isoformat(),
            age_days=age_days,
            positive_sightings=len(pos_sights),
            false_positive_sightings=len(fp_sights),
        )

    def record_sighting(
        self,
        store: DualGraphStore,
        *,
        investigation_id: str | None,
        entity_type: EntityType,
        value: str,
        sighting_type: str = "positive",
        source_name: str = "analyst",
        confidence: int = 85,
        note: str | None = None,
        observed_at: str | None = None,
        as_of_utc: datetime | None = None,
    ) -> dict[str, Any]:
        """Record a sighting (positive | false_positive | expiration | reconfirm) and return updated decay state."""
        stype = str(sighting_type or "positive").strip().lower()
        if stype not in VALID_SIGHTING_TYPES:
            raise ValueError(f"Invalid sighting_type '{sighting_type}'. Choose from: {sorted(VALID_SIGHTING_TYPES)}.")

        norm = normalize_entity_value(entity_type, value)
        entity: EntityRecord | None = None
        if investigation_id:
            for e in store.get_investigation_entities(investigation_id):
                if e.entity_type == entity_type and e.canonical_value == norm:
                    entity = e
                    break
        if entity is None:
            entity = store.get_entity_by_value(entity_type, norm)
        if entity is None:
            raise ValueError(f"Entity '{entity_type.value}:{norm}' not found in Dual-Graph store.")

        obs_ts = observed_at or utcnow_iso()
        saved = store.record_entity_sighting(
            entity_id=entity.id,
            sighting_type=stype,
            source_name=source_name,
            investigation_id=investigation_id,
            confidence=confidence,
            note=note,
            observed_at=obs_ts,
        )
        all_sights = store.get_entity_sightings(entity.id)
        assessment = self.evaluate_entity(entity, all_sights, as_of_utc=as_of_utc)
        return {
            "sighting": saved,
            "entity": f"{entity.entity_type.value}:{entity.canonical_value}",
            "updated_decay": assessment.to_dict(),
        }

    def compile_watchlist(
        self,
        store: DualGraphStore,
        investigation_id: str,
        *,
        active_only: bool = True,
        min_score: float = 60.0,
        include_hunting_leads: bool = False,
        as_of_utc: datetime | None = None,
    ) -> DecayWatchlistReport:
        """Evaluate every entity in an investigation and produce a decay-gated SIEM watchlist."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        now = as_of_utc.astimezone(timezone.utc) if as_of_utc is not None else datetime.now(timezone.utc)
        entities = store.get_investigation_entities(inv.id)
        sightings_by_entity = store.get_investigation_sightings(inv.id)

        active_inds: list[EntityDecayAssessment] = []
        persistent_know: list[EntityDecayAssessment] = []
        sup_expired: list[EntityDecayAssessment] = []
        sup_fp: list[EntityDecayAssessment] = []
        sup_hygiene: list[EntityDecayAssessment] = []
        all_rows: list[EntityDecayAssessment] = []

        for ent in entities:
            sights = sightings_by_entity.get(ent.id, [])
            assess = self.evaluate_entity(ent, sights, as_of_utc=now, min_blocking_score=min_score)
            all_rows.append(assess)

            if assess.status == "revoked_fp":
                sup_fp.append(assess)
            elif assess.status == "hygiene_excluded":
                sup_hygiene.append(assess)
            elif assess.status == "persistent":
                persistent_know.append(assess)
            elif assess.status == "expired":
                sup_expired.append(assess)
            else:
                # status == "active"
                meets_disposition = assess.is_confirmed_ioc or include_hunting_leads
                meets_score = (assess.decay_score >= float(min_score)) if active_only else True
                if meets_disposition and meets_score:
                    active_inds.append(assess)
                elif not meets_score:
                    sup_expired.append(assess)

        active_inds.sort(key=lambda a: (-a.decay_score, a.entity_type, a.canonical_value))
        return DecayWatchlistReport(
            investigation_id=inv.id,
            evaluated_at_utc=now.isoformat(),
            min_score=float(min_score),
            active_only=bool(active_only),
            total_entities=len(entities),
            active_blocklist_count=len(active_inds),
            persistent_ttp_count=len(persistent_know),
            expired_count=len(sup_expired),
            revoked_fp_count=len(sup_fp),
            hygiene_excluded_count=len(sup_hygiene),
            active_indicators=active_inds,
            persistent_knowledge=persistent_know,
            suppressed_expired=sup_expired,
            suppressed_revoked_fp=sup_fp,
            suppressed_hygiene=sup_hygiene,
            all_assessments=all_rows,
        )
