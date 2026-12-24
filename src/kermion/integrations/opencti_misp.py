"""Bidirectional OpenCTI (STIX 2.1 / GraphQL) & MISP (Event/Attribute + Warninglist) Bridge (CF-085).

Solves Pain Point P4 ("Run-Both" TIP Friction & Polluted Blocklists):
  - **Pull (Read-Only Enrich):** Imports OpenCTI STIX 2.1 bundles / GraphQL subgraphs and MISP
    Event JSON (including nested Objects, Galaxy tags, and Sightings) straight into Kermion's
    Dual-Graph through `SidecarInvestigationKernel.record_evidence()` — minting immutable
    SHA-256 receipts, running Stage-1 ML prompt-injection quarantine, applying Pivot Hygiene,
    and hydrating `entity_sightings` (including `false_positive` and STIX `revoked: true`).
  - **Push (Bell-LaPadula, Hygiene, Warninglist & Decay Gated):** Exports Kermion cases back to
    OpenCTI STIX 2.1 bundles or MISP Event JSON with `valid_until`, `decay_score` /
    `x_opencti_score`, TLP markings/tags, STIX/MISP Sightings, and MISP Warninglist + Pivot
    Hygiene gating so stale IPs, revoked FPs, CDNs, and sinkholes NEVER pollute production TIPs.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
from typing import Any, Callable
from urllib.parse import urlparse
import uuid

import stix2

from ..decay import EntityDecayAssessment, IOCDecayEngine, NON_DECAYING_TYPES, parse_utc_iso
from ..hygiene import PivotHygieneEngine
from ..mcp_registry import TLP_RANK
from ..models import (
    EntityRecord,
    EntityType,
    HygieneAction,
    TLPLevel,
    canonical_json_sha256,
    normalize_entity_value,
    utcnow_iso,
)
from ..policy import unwrap_embedded_ipv4
from ..sidecar import SidecarInvestigationKernel
from ..storage import DualGraphStore


HttpCallable = Callable[[str, dict[str, str], dict[str, Any] | None], dict[str, Any]]

MISP_TLP_TAG_MAP: dict[TLPLevel, str] = {
    TLPLevel.CLEAR: "tlp:clear",
    TLPLevel.GREEN: "tlp:green",
    TLPLevel.AMBER: "tlp:amber",
    TLPLevel.AMBER_STRICT: "tlp:amber+strict",
    TLPLevel.RED: "tlp:red",
}

STIX_TLP_MARKING_MAP: dict[TLPLevel, Any] = {
    TLPLevel.CLEAR: stix2.TLP_WHITE,
    TLPLevel.GREEN: stix2.TLP_GREEN,
    TLPLevel.AMBER: stix2.TLP_AMBER,
    TLPLevel.AMBER_STRICT: stix2.TLP_AMBER,
    TLPLevel.RED: stix2.TLP_RED,
}

_MISP_TO_ENTITY_TYPE: dict[str, EntityType] = {
    "ip-dst": EntityType.IP,
    "ip-src": EntityType.IP,
    "domain": EntityType.DOMAIN,
    "hostname": EntityType.DOMAIN,
    "url": EntityType.URL,
    "uri": EntityType.URL,
    "sha256": EntityType.SHA256,
    "vulnerability": EntityType.CVE,
    "as": EntityType.ASN,
    "email-src": EntityType.EMAIL,
    "email-dst": EntityType.EMAIL,
    "btc": EntityType.CRYPTO_WALLET,
    "x509-fingerprint-sha256": EntityType.CERTIFICATE,
    "ja3-fingerprint-md5": EntityType.JA4_FINGERPRINT,
    "jarm-fingerprint": EntityType.JA4_FINGERPRINT,
    "malware-type": EntityType.MALWARE,
    "threat-actor": EntityType.INTRUSION_SET,
}

_ENTITY_TO_MISP_ATTR: dict[EntityType, tuple[str, str]] = {
    EntityType.IP: ("ip-dst", "Network activity"),
    EntityType.DOMAIN: ("domain", "Network activity"),
    EntityType.URL: ("url", "Network activity"),
    EntityType.SHA256: ("sha256", "Payload delivery"),
    EntityType.CVE: ("vulnerability", "External analysis"),
    EntityType.ASN: ("AS", "Network activity"),
    EntityType.EMAIL: ("email-src", "Payload delivery"),
    EntityType.CRYPTO_WALLET: ("btc", "Financial fraud"),
    EntityType.CERTIFICATE: ("x509-fingerprint-sha256", "Network activity"),
    EntityType.JA4_FINGERPRINT: ("ja3-fingerprint-md5", "Network activity"),
}

_STIX_PATTERN_PATTERNS: list[tuple[EntityType, re.Pattern[str]]] = [
    (EntityType.IP, re.compile(r"ipv[46]-addr:value\s*=\s*'([^']+)'", re.I)),
    (EntityType.DOMAIN, re.compile(r"domain-name:value\s*=\s*'([^']+)'", re.I)),
    (EntityType.URL, re.compile(r"url:value\s*=\s*'([^']+)'", re.I)),
    (EntityType.SHA256, re.compile(r"file:hashes\.'SHA-256'\s*=\s*'([a-fA-F0-9]{64})'", re.I)),
    (EntityType.EMAIL, re.compile(r"email-addr:value\s*=\s*'([^']+)'", re.I)),
]

_ATTACK_ID_RE = re.compile(r"\b(T1\d{3}(?:\.\d{3})?|AML\.T\d{4}(?:\.\d{3})?)\b", re.I)


def _stix_indicator_pattern(ent: EntityRecord) -> str | None:
    v = ent.canonical_value.replace("\\", "\\\\").replace("'", "\\'")
    if ent.entity_type == EntityType.IP:
        try:
            ip_obj = ipaddress.ip_address(ent.canonical_value)
            prop = "ipv6-addr:value" if ip_obj.version == 6 else "ipv4-addr:value"
        except ValueError:
            prop = "ipv4-addr:value"
        return f"[{prop} = '{v}']"
    if ent.entity_type == EntityType.DOMAIN:
        return f"[domain-name:value = '{v}']"
    if ent.entity_type == EntityType.URL:
        return f"[url:value = '{v}']"
    if ent.entity_type == EntityType.SHA256:
        return f"[file:hashes.'SHA-256' = '{v}']"
    if ent.entity_type == EntityType.EMAIL:
        return f"[email-addr:value = '{v}']"
    return None


def _entity_to_stix_sco_or_sdo(ent: EntityRecord, marking_id: str) -> Any | None:
    if ent.entity_type == EntityType.IP:
        try:
            ip_obj = ipaddress.ip_address(ent.canonical_value)
            if ip_obj.version == 6:
                return stix2.IPv6Address(value=ent.canonical_value, object_marking_refs=[marking_id])
        except ValueError:
            pass
        return stix2.IPv4Address(value=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.DOMAIN:
        return stix2.DomainName(value=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.URL:
        return stix2.URL(value=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.SHA256:
        return stix2.File(hashes={"SHA-256": ent.canonical_value}, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.ASN:
        num = int(re.sub(r"\D", "", ent.canonical_value) or "0")
        if num > 0:
            return stix2.AutonomousSystem(number=num, name=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.CVE:
        return stix2.Vulnerability(name=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.ATTACK_PATTERN:
        src_name = "mitre-atlas" if ent.canonical_value.upper().startswith("AML.") else "mitre-attack"
        return stix2.AttackPattern(
            name=ent.canonical_value,
            external_references=[{"source_name": src_name, "external_id": ent.canonical_value.upper()}],
            object_marking_refs=[marking_id],
        )
    if ent.entity_type == EntityType.MALWARE:
        return stix2.Malware(name=ent.canonical_value, is_family=True, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.INTRUSION_SET:
        return stix2.IntrusionSet(name=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.CAMPAIGN:
        return stix2.Campaign(name=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type == EntityType.EMAIL:
        return stix2.EmailAddress(value=ent.canonical_value, object_marking_refs=[marking_id])
    if ent.entity_type in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK):
        return stix2.Infrastructure(
            name=f"{ent.entity_type.value}:{ent.canonical_value[:24]}",
            infrastructure_types=["exfiltration"],
            object_marking_refs=[marking_id],
        )
    return None


def _validate_tip_endpoint_url(url: str, case_tlp: TLPLevel, *, allow_internal_tip: bool = True) -> None:
    """Block cloud-metadata/SSRF endpoints and prevent TLP:RED leakage to external internet hosts."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid TIP endpoint URL: '{url}'.")
    host = parsed.hostname.strip().lower()
    is_loopback = host in ("localhost", "127.0.0.1", "::1")

    try:
        ip_obj = ipaddress.ip_address(host)
        emb, emb_kind = unwrap_embedded_ipv4(ip_obj)
        if emb is not None and emb_kind is not None:
            raise ValueError(f"SSRF BLOCKED: embedded IPv4 ({emb_kind}) disallowed for TIP endpoint.")
        if ip_obj.is_link_local or str(ip_obj) == "169.254.169.254":
            raise ValueError(f"SSRF BLOCKED: link-local/metadata address '{host}' disallowed for TIP endpoint.")
        is_loopback = is_loopback or ip_obj.is_loopback
        is_private = ip_obj.is_private
    except ValueError as exc:
        if "SSRF BLOCKED" in str(exc):
            raise
        is_private = host.endswith((".internal", ".local", ".lan", ".corp"))

    if case_tlp == TLPLevel.RED and not (is_loopback or (allow_internal_tip and is_private)):
        raise PermissionError(
            f"TLP:RED EGRESS BLOCKED: cannot connect to external TIP endpoint '{host}' under TLP:RED."
        )


def _extract_tlp_from_stix_objects(objs: list[dict[str, Any]], fallback: TLPLevel) -> TLPLevel:
    highest = fallback
    marking_by_id: dict[str, TLPLevel] = {}
    for obj in objs:
        if str(obj.get("type") or "").lower() == "marking-definition":
            mid = str(obj.get("id") or "")
            name = str(obj.get("name") or "").upper()
            tlp_val = str((obj.get("definition") or {}).get("tlp") or "").upper()
            token = f"{name} {tlp_val}"
            if "AMBER+STRICT" in token or "AMBER_STRICT" in token:
                marking_by_id[mid] = TLPLevel.AMBER_STRICT
            elif "RED" in token:
                marking_by_id[mid] = TLPLevel.RED
            elif "AMBER" in token:
                marking_by_id[mid] = TLPLevel.AMBER
            elif "GREEN" in token:
                marking_by_id[mid] = TLPLevel.GREEN
            elif "WHITE" in token or "CLEAR" in token:
                marking_by_id[mid] = TLPLevel.CLEAR
    for cand in marking_by_id.values():
        if TLP_RANK[cand] > TLP_RANK[highest]:
            highest = cand
    return highest


def _extract_tlp_from_misp_tags(tags: list[Any], fallback: TLPLevel) -> TLPLevel:
    highest = fallback
    for tag in tags or []:
        tname = str(tag.get("name") if isinstance(tag, dict) else tag).strip().lower()
        cand: TLPLevel | None = None
        if tname in ("tlp:red",):
            cand = TLPLevel.RED
        elif tname in ("tlp:amber+strict", "tlp:amber-strict"):
            cand = TLPLevel.AMBER_STRICT
        elif tname in ("tlp:amber",):
            cand = TLPLevel.AMBER
        elif tname in ("tlp:green",):
            cand = TLPLevel.GREEN
        elif tname in ("tlp:clear", "tlp:white"):
            cand = TLPLevel.CLEAR
        if cand is not None and TLP_RANK[cand] > TLP_RANK[highest]:
            highest = cand
    return highest


@dataclass
class TIPPullResult:
    platform: str  # opencti | misp
    investigation_id: str
    source_name: str
    tlp_level: str
    receipt_id: str
    receipt_sha256: str
    entities_imported: int
    relationships_imported: int
    sightings_imported: int
    revoked_indicators_flagged: int
    hygiene_interventions: int
    prompt_injection_hit: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "platform": self.platform,
            "investigation_id": self.investigation_id,
            "source_name": self.source_name,
            "tlp_level": self.tlp_level,
            "receipt_id": self.receipt_id,
            "receipt_sha256": self.receipt_sha256,
            "entities_imported": self.entities_imported,
            "relationships_imported": self.relationships_imported,
            "sightings_imported": self.sightings_imported,
            "revoked_indicators_flagged": self.revoked_indicators_flagged,
            "hygiene_interventions": self.hygiene_interventions,
            "prompt_injection_hit": self.prompt_injection_hit,
        }


@dataclass
class TIPPushResult:
    platform: str  # opencti | misp
    investigation_id: str
    tlp_level: str
    active_only: bool
    min_decay_score: float
    exported_indicators: int
    exported_knowledge_objects: int
    exported_relationships: int
    exported_sightings: int
    skipped_hygiene: list[dict[str, str]] = field(default_factory=list)
    skipped_decay: list[dict[str, Any]] = field(default_factory=list)
    skipped_revoked_fp: list[dict[str, Any]] = field(default_factory=list)
    payload_sha256: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    remote_push_response: dict[str, Any] | None = None

    def to_dict(self, *, include_payload: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "platform": self.platform,
            "investigation_id": self.investigation_id,
            "tlp_level": self.tlp_level,
            "active_only": self.active_only,
            "min_decay_score": self.min_decay_score,
            "exported_indicators": self.exported_indicators,
            "exported_knowledge_objects": self.exported_knowledge_objects,
            "exported_relationships": self.exported_relationships,
            "exported_sightings": self.exported_sightings,
            "skipped_hygiene_count": len(self.skipped_hygiene),
            "skipped_decay_count": len(self.skipped_decay),
            "skipped_revoked_fp_count": len(self.skipped_revoked_fp),
            "skipped_hygiene": self.skipped_hygiene,
            "skipped_decay": self.skipped_decay,
            "skipped_revoked_fp": self.skipped_revoked_fp,
            "payload_sha256": self.payload_sha256,
        }
        if self.remote_push_response is not None:
            out["remote_push_response"] = self.remote_push_response
        if include_payload:
            out["payload"] = self.payload
        return out


class OpenCTIMISPBridge:
    """Bidirectional, Hygiene/Warninglist/Decay-gated OpenCTI & MISP bridge."""

    def __init__(self, decay_engine: IOCDecayEngine | None = None) -> None:
        self.decay = decay_engine or IOCDecayEngine()

    def _build_hygiene(self, warninglist_paths: list[str | Path] | None = None) -> PivotHygieneEngine:
        hyg = PivotHygieneEngine(allow_internal_assets=False)
        for wp in warninglist_paths or []:
            p = Path(wp)
            if p.is_file():
                hyg.load_misp_warninglist_json(p)
        return hyg

    def _enforce_push_tlp(self, case_tlp: TLPLevel, target_tlp: TLPLevel | None) -> TLPLevel:
        eff_tlp = target_tlp or case_tlp
        if TLP_RANK[eff_tlp] < TLP_RANK[case_tlp]:
            raise PermissionError(
                f"BELL-LAPADULA PUSH BLOCKED: Investigation is TLP:{case_tlp.value}; "
                f"cannot push unredacted indicators to lower-TLP destination TLP:{eff_tlp.value}."
            )
        return eff_tlp

    # ------------------------------------------------------------------
    # OPENCTI (STIX 2.1 Bundle & GraphQL) — PULL
    # ------------------------------------------------------------------
    def pull_opencti_stix_bundle(
        self,
        store: DualGraphStore,
        investigation_id: str,
        bundle_or_json: str | dict[str, Any],
        *,
        source_name: str = "opencti_stix",
        admiralty_reliability: str = "B",
        tlp_override: TLPLevel | None = None,
    ) -> TIPPullResult:
        """Import an OpenCTI STIX 2.1 bundle into Dual-Graph with SHA-256 receipts & sighting hydration."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        data = json.loads(bundle_or_json) if isinstance(bundle_or_json, str) else dict(bundle_or_json)
        objs = data.get("objects")
        if not isinstance(objs, list):
            raise ValueError("Invalid OpenCTI STIX 2.1 bundle: missing 'objects' list.")

        eff_tlp = tlp_override or _extract_tlp_from_stix_objects(
            [o for o in objs if isinstance(o, dict)], fallback=inv.tlp_level
        )
        bundle_id = str(data.get("id") or f"bundle--{canonical_json_sha256(data)[:16]}")

        entities_payload: list[dict[str, Any]] = []
        relationships_payload: list[dict[str, Any]] = []
        facts: list[str] = []
        stix_id_to_ref: dict[str, tuple[EntityType, str]] = {}
        pending_sightings: list[dict[str, Any]] = []
        revoked_targets: list[tuple[EntityType, str, str]] = []
        seen_ent_keys: set[tuple[str, str]] = set()

        def _register_ent(
            stix_id: str,
            et: EntityType,
            val: str,
            *,
            disp: str = "confirmed_ioc",
            attrs: dict[str, Any] | None = None,
        ) -> None:
            norm = normalize_entity_value(et, val)
            if not norm:
                return
            if stix_id:
                stix_id_to_ref[stix_id] = (et, norm)
            k = (et.value, norm)
            if k not in seen_ent_keys:
                seen_ent_keys.add(k)
                entities_payload.append(
                    {
                        "entity_type": et.value,
                        "value": norm,
                        "disposition": disp,
                        "attributes": dict(attrs or {}),
                    }
                )

        # Pass 1: Extract Indicators, SCOs, and SDOs
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            otype = str(obj.get("type") or "").lower()
            sid = str(obj.get("id") or "")

            if otype == "indicator":
                pat = str(obj.get("pattern") or "")
                score = obj.get("x_opencti_score")
                detection_flag = obj.get("x_opencti_detection")
                revoked = bool(obj.get("revoked", False))
                valid_from = str(obj.get("valid_from") or "")
                valid_until = str(obj.get("valid_until") or "")
                disp = "confirmed_ioc" if (detection_flag is not False and (score is None or int(score) >= 50)) else "hunting_lead"

                for et, rx in _STIX_PATTERN_PATTERNS:
                    for m in rx.findall(pat):
                        attrs = {
                            "stix_id": sid,
                            "opencti_score": int(score) if score is not None else None,
                            "valid_from": valid_from or None,
                            "valid_until": valid_until or None,
                            "opencti_revoked": revoked,
                            "source": source_name,
                        }
                        _register_ent(sid, et, m, disp=disp, attrs={k: v for k, v in attrs.items() if v is not None})
                        if revoked:
                            revoked_targets.append((et, normalize_entity_value(et, m), str(obj.get("description") or "STIX indicator marked revoked=true in OpenCTI.")))
            elif otype in ("ipv4-addr", "ipv6-addr") and obj.get("value"):
                _register_ent(sid, EntityType.IP, str(obj["value"]), attrs={"stix_id": sid, "opencti_score": obj.get("x_opencti_score")})
            elif otype == "domain-name" and obj.get("value"):
                _register_ent(sid, EntityType.DOMAIN, str(obj["value"]), attrs={"stix_id": sid, "opencti_score": obj.get("x_opencti_score")})
            elif otype == "url" and obj.get("value"):
                _register_ent(sid, EntityType.URL, str(obj["value"]), attrs={"stix_id": sid})
            elif otype == "email-addr" and obj.get("value"):
                _register_ent(sid, EntityType.EMAIL, str(obj["value"]), attrs={"stix_id": sid})
            elif otype == "file":
                hashes = obj.get("hashes") if isinstance(obj.get("hashes"), dict) else {}
                sha256 = hashes.get("SHA-256") or hashes.get("sha256")
                if sha256:
                    _register_ent(sid, EntityType.SHA256, str(sha256), attrs={"stix_id": sid, "filename": obj.get("name")})
            elif otype == "autonomous-system" and obj.get("number"):
                _register_ent(sid, EntityType.ASN, f"AS{obj['number']}", attrs={"stix_id": sid, "org": obj.get("name")})
            elif otype == "x509-certificate":
                hashes = obj.get("hashes") if isinstance(obj.get("hashes"), dict) else {}
                fp = hashes.get("SHA-256") or obj.get("serial_number")
                if fp:
                    _register_ent(sid, EntityType.CERTIFICATE, str(fp), attrs={"stix_id": sid, "subject": obj.get("subject"), "issuer": obj.get("issuer")})
            elif otype == "vulnerability" and obj.get("name"):
                _register_ent(sid, EntityType.CVE, str(obj["name"]).upper(), attrs={"stix_id": sid})
            elif otype == "malware" and obj.get("name"):
                _register_ent(sid, EntityType.MALWARE, str(obj["name"]), attrs={"stix_id": sid})
            elif otype in ("intrusion-set", "threat-actor") and obj.get("name"):
                _register_ent(sid, EntityType.INTRUSION_SET, str(obj["name"]), attrs={"stix_id": sid})
            elif otype == "campaign" and obj.get("name"):
                _register_ent(sid, EntityType.CAMPAIGN, str(obj["name"]), attrs={"stix_id": sid})
            elif otype == "attack-pattern":
                tid = str(obj.get("x_mitre_id") or "").strip()
                if not tid:
                    for ref in obj.get("external_references") or []:
                        if isinstance(ref, dict) and ref.get("external_id"):
                            tid = str(ref["external_id"]).strip()
                            break
                if tid:
                    _register_ent(sid, EntityType.ATTACK_PATTERN, tid.upper(), attrs={"stix_id": sid, "name": obj.get("name")})

        # Pass 2: Extract Relationships & Sightings
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            otype = str(obj.get("type") or "").lower()
            if otype == "relationship":
                s_ref = stix_id_to_ref.get(str(obj.get("source_ref") or ""))
                t_ref = stix_id_to_ref.get(str(obj.get("target_ref") or ""))
                if s_ref and t_ref and s_ref != t_ref:
                    relationships_payload.append(
                        {
                            "source_type": s_ref[0].value,
                            "source_value": s_ref[1],
                            "rel_type": str(obj.get("relationship_type") or "associated-with").replace("-", "_"),
                            "target_type": t_ref[0].value,
                            "target_value": t_ref[1],
                            "attributes": {"stix_relationship_id": obj.get("id", "")},
                        }
                    )
            elif otype == "sighting":
                target_ref = stix_id_to_ref.get(str(obj.get("sighting_of_ref") or ""))
                if target_ref:
                    stype = "false_positive" if bool(obj.get("x_kermion_false_positive") or obj.get("x_opencti_negative")) else "positive"
                    obs_ts = str(obj.get("last_seen") or obj.get("first_seen") or obj.get("modified") or utcnow_iso())
                    pending_sightings.append(
                        {
                            "entity_type": target_ref[0],
                            "value": target_ref[1],
                            "sighting_type": stype,
                            "observed_at": obs_ts,
                            "confidence": int(obj.get("confidence") or 80),
                            "note": str(obj.get("description") or f"Imported STIX sighting (count={obj.get('count', 1)})"),
                        }
                    )

        facts.append(
            f"Pulled OpenCTI STIX 2.1 bundle '{bundle_id}' ({len(objs)} objects): "
            f"extracted {len(entities_payload)} canonical entities, {len(relationships_payload)} relationships, "
            f"{len(pending_sightings)} sightings ({len(revoked_targets)} revoked)."
        )

        kernel = SidecarInvestigationKernel(store=store)
        rec_out = kernel.record_evidence(
            investigation_id=inv.id,
            source_name=source_name,
            provider_family="opencti",
            admiralty_reliability=admiralty_reliability,
            tlp_level=eff_tlp,
            network_zone="external",
            query_ref=f"opencti://bundle/{bundle_id}",
            facts=facts,
            raw_payload=data,
            entities=entities_payload,
            relationships=relationships_payload,
        )

        # Hydrate sightings & STIX revoked flags into append-only entity_sightings
        sightings_saved = 0
        for s_item in pending_sightings:
            ent = store.get_entity_by_value(s_item["entity_type"], s_item["value"])
            if ent is not None:
                store.record_entity_sighting(
                    entity_id=ent.id,
                    sighting_type=s_item["sighting_type"],
                    source_name=source_name,
                    investigation_id=inv.id,
                    confidence=s_item["confidence"],
                    note=s_item["note"],
                    observed_at=s_item["observed_at"],
                )
                sightings_saved += 1

        revoked_saved = 0
        for et, val, reason in revoked_targets:
            ent = store.get_entity_by_value(et, val)
            if ent is not None:
                store.record_entity_sighting(
                    entity_id=ent.id,
                    sighting_type="expiration",
                    source_name=source_name,
                    investigation_id=inv.id,
                    confidence=90,
                    note=reason,
                )
                revoked_saved += 1

        return TIPPullResult(
            platform="opencti",
            investigation_id=inv.id,
            source_name=source_name,
            tlp_level=eff_tlp.value,
            receipt_id=rec_out["receipt_id"],
            receipt_sha256=rec_out["receipt_sha256"],
            entities_imported=rec_out["entities_recorded"],
            relationships_imported=rec_out["relationships_recorded"],
            sightings_imported=sightings_saved,
            revoked_indicators_flagged=revoked_saved,
            hygiene_interventions=len(rec_out["hygiene_interventions"]),
            prompt_injection_hit=bool(rec_out["prompt_injection_hit"]),
        )

    def pull_opencti_graphql(
        self,
        store: DualGraphStore,
        investigation_id: str,
        *,
        endpoint_url: str,
        api_token: str,
        search_term: str,
        first: int = 25,
        source_name: str = "opencti_graphql",
        admiralty_reliability: str = "B",
        http_post: HttpCallable | None = None,
    ) -> TIPPullResult:
        """Query OpenCTI's GraphQL API for matching indicators/observables and ingest via STIX 2.1."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")
        _validate_tip_endpoint_url(endpoint_url, inv.tlp_level)

        gql_query = (
            "query KermionIndicatorPull($search: String, $first: Int) { "
            "indicators(search: $search, first: $first) { edges { node { "
            "id standard_id pattern valid_from valid_until revoked x_opencti_score x_opencti_detection description "
            "} } } }"
        )
        headers = {
            "Authorization": f"Bearer {api_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        body = {"query": gql_query, "variables": {"search": search_term, "first": max(1, min(100, int(first)))}}

        if http_post is not None:
            resp_json = http_post(endpoint_url, headers, body)
        else:
            import requests

            try:
                r = requests.post(endpoint_url, headers=headers, json=body, timeout=20, allow_redirects=False)
                r.raise_for_status()
                resp_json = r.json()
            except Exception as exc:
                safe_msg = str(exc).replace(api_token, "[REDACTED]") if api_token else str(exc)
                raise RuntimeError(f"OpenCTI GraphQL request failed: {safe_msg}") from None

        edges = (((resp_json or {}).get("data") or {}).get("indicators") or {}).get("edges") or []
        stix_objects: list[dict[str, Any]] = []
        for edge in edges:
            node = edge.get("node") if isinstance(edge, dict) else None
            if not isinstance(node, dict) or not node.get("pattern"):
                continue
            stix_objects.append(
                {
                    "type": "indicator",
                    "spec_version": "2.1",
                    "id": str(node.get("standard_id") or f"indicator--{uuid.uuid4()}"),
                    "pattern": str(node["pattern"]),
                    "pattern_type": "stix",
                    "valid_from": str(node.get("valid_from") or utcnow_iso()),
                    "valid_until": node.get("valid_until"),
                    "revoked": bool(node.get("revoked", False)),
                    "x_opencti_score": node.get("x_opencti_score"),
                    "x_opencti_detection": node.get("x_opencti_detection"),
                    "description": str(node.get("description") or ""),
                }
            )
        bundle = {"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": stix_objects}
        return self.pull_opencti_stix_bundle(
            store,
            investigation_id,
            bundle,
            source_name=source_name,
            admiralty_reliability=admiralty_reliability,
        )

    # ------------------------------------------------------------------
    # OPENCTI (STIX 2.1 Bundle) — PUSH (Hygiene + Warninglist + Decay Gated)
    # ------------------------------------------------------------------
    def push_opencti_stix_bundle(
        self,
        store: DualGraphStore,
        investigation_id: str,
        *,
        active_only: bool = True,
        min_decay_score: float = 60.0,
        target_tlp: TLPLevel | None = None,
        include_hunting_leads: bool = False,
        as_of_utc: datetime | None = None,
        warninglist_paths: list[str | Path] | None = None,
        endpoint_url: str | None = None,
        api_token: str | None = None,
        http_post: HttpCallable | None = None,
    ) -> TIPPushResult:
        """Compile a Hygiene-, Warninglist-, TLP-, and Decay-gated OpenCTI STIX 2.1 bundle."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        eff_tlp = self._enforce_push_tlp(inv.tlp_level, target_tlp)
        now = as_of_utc.astimezone(timezone.utc) if as_of_utc is not None else datetime.now(timezone.utc)
        hygiene = self._build_hygiene(warninglist_paths)

        entities = store.get_investigation_entities(inv.id)
        rels = store.get_investigation_relationships(inv.id)
        receipts = store.get_investigation_receipts(inv.id)
        sightings_by_ent = store.get_investigation_sightings(inv.id)
        marking = STIX_TLP_MARKING_MAP[eff_tlp]

        objects: list[Any] = [marking]
        campaign = stix2.Campaign(
            name=inv.title,
            description=f"{inv.objective} (Kermion Investigation {inv.id}; TLP:{eff_tlp.value}; {len(receipts)} receipts)",
            object_marking_refs=[marking.id],
        )
        objects.append(campaign)

        stix_id_map: dict[str, str] = {}
        indicator_id_map: dict[str, str] = {}
        skipped_hygiene: list[dict[str, str]] = []
        skipped_decay: list[dict[str, Any]] = []
        skipped_fp: list[dict[str, Any]] = []
        exported_ind = 0
        exported_know = 0
        exported_sights = 0

        for ent in entities:
            # Re-evaluate against fresh Pivot Hygiene + MISP Warninglists!
            verdict = hygiene.evaluate(ent.entity_type, ent.canonical_value, ent.attributes)
            if ent.hygiene_status != HygieneAction.ALLOW or verdict.action != HygieneAction.ALLOW:
                skipped_hygiene.append(
                    {
                        "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                        "action": verdict.action.value if verdict.action != HygieneAction.ALLOW else ent.hygiene_status.value,
                        "reason": verdict.reason if verdict.action != HygieneAction.ALLOW else str(ent.hygiene_reason or "hygiene_blocked"),
                    }
                )
                continue

            sights = sightings_by_ent.get(ent.id, [])
            assess: EntityDecayAssessment = self.decay.evaluate_entity(
                ent, sights, as_of_utc=now, min_blocking_score=min_decay_score
            )

            if assess.status == "revoked_fp":
                skipped_fp.append(
                    {
                        "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                        "reason": assess.revocation_reason or "false_positive",
                    }
                )
                continue

            is_knowledge = ent.entity_type in NON_DECAYING_TYPES or ent.entity_type in (EntityType.CVE, EntityType.ASN)
            if not is_knowledge:
                if active_only and (assess.status != "active" or assess.decay_score < float(min_decay_score)):
                    skipped_decay.append(
                        {
                            "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                            "decay_score": assess.decay_score,
                            "status": assess.status,
                            "valid_until": assess.valid_until,
                        }
                    )
                    continue
                if not assess.is_confirmed_ioc and not include_hunting_leads:
                    skipped_decay.append(
                        {
                            "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                            "decay_score": assess.decay_score,
                            "status": "uncorroborated_hunting_lead",
                            "valid_until": assess.valid_until,
                        }
                    )
                    continue

            sco_or_sdo = _entity_to_stix_sco_or_sdo(ent, marking.id)
            if sco_or_sdo is not None:
                objects.append(sco_or_sdo)
                stix_id_map[ent.id] = sco_or_sdo.id
                if is_knowledge:
                    exported_know += 1

            pattern = _stix_indicator_pattern(ent)
            if pattern is not None:
                ind_kwargs: dict[str, Any] = {
                    "name": f"{ent.entity_type.value.upper()}: {ent.canonical_value}",
                    "pattern": pattern,
                    "pattern_type": "stix",
                    "valid_from": parse_utc_iso(assess.anchor_utc, fallback=now),
                    "confidence": int(round(assess.decay_score)),
                    "object_marking_refs": [marking.id],
                    "custom_properties": {
                        "x_opencti_score": int(round(assess.decay_score)),
                        "x_opencti_detection": bool(assess.active_for_blocking),
                        "x_kermion_decay_profile": assess.profile_id,
                        "x_kermion_tlp": eff_tlp.value,
                    },
                }
                if assess.valid_until:
                    ind_kwargs["valid_until"] = parse_utc_iso(assess.valid_until, fallback=now)
                ind_obj = stix2.Indicator(**ind_kwargs)
                objects.append(ind_obj)
                indicator_id_map[ent.id] = ind_obj.id
                stix_id_map.setdefault(ent.id, ind_obj.id)
                exported_ind += 1

                if sco_or_sdo is not None:
                    objects.append(
                        stix2.Relationship(
                            relationship_type="based-on",
                            source_ref=ind_obj.id,
                            target_ref=sco_or_sdo.id,
                            object_marking_refs=[marking.id],
                        )
                    )

                # Emit STIX 2.1 Sightings for positive observations
                pos_sights = [s for s in sights if str(s.get("sighting_type", "")).lower() in ("positive", "reconfirm")]
                if pos_sights:
                    first_s = parse_utc_iso(pos_sights[0].get("observed_at"), fallback=now)
                    last_s = parse_utc_iso(pos_sights[-1].get("observed_at"), fallback=now)
                    objects.append(
                        stix2.Sighting(
                            sighting_of_ref=ind_obj.id,
                            first_seen=first_s,
                            last_seen=last_s,
                            count=len(pos_sights),
                            description=f"Kermion verified sightings from {', '.join(sorted({str(s.get('source_name', 'analyst')) for s in pos_sights}))}",
                            object_marking_refs=[marking.id],
                        )
                    )
                    exported_sights += 1

        exported_rels = 0
        for r in rels:
            s_sid = stix_id_map.get(r.source_entity_id)
            t_sid = stix_id_map.get(r.target_entity_id)
            if s_sid and t_sid and s_sid != t_sid:
                objects.append(
                    stix2.Relationship(
                        relationship_type=r.rel_type.value.replace("_", "-"),
                        source_ref=s_sid,
                        target_ref=t_sid,
                        description=f"Admiralty={r.admiralty_grade}; ReceiptID={r.evidence_receipt_id}",
                        confidence=r.confidence,
                        object_marking_refs=[marking.id],
                    )
                )
                exported_rels += 1

        receipt_lines = [
            f"- {r.source_name} ({r.source_reliability}) sha256={r.content_sha256[:16]} query={r.query_ref}"
            for r in receipts
        ]
        objects.append(
            stix2.Note(
                abstract="Kermion Provenance & Decay Gate Summary",
                content=(
                    f"TLP:{eff_tlp.value} | active_only={active_only} | min_decay_score={min_decay_score}\n"
                    f"Skipped hygiene={len(skipped_hygiene)}, expired/low-score={len(skipped_decay)}, revoked_fp={len(skipped_fp)}\n"
                    + ("\n".join(receipt_lines) if receipt_lines else "No external receipts.")
                ),
                object_refs=[campaign.id],
                object_marking_refs=[marking.id],
            )
        )

        bundle = stix2.Bundle(objects=objects, allow_custom=True)
        bundle_dict = json.loads(bundle.serialize())
        payload_sha = canonical_json_sha256(bundle_dict)

        remote_resp: dict[str, Any] | None = None
        if endpoint_url:
            _validate_tip_endpoint_url(endpoint_url, eff_tlp)
            headers = {
                "Authorization": f"Bearer {api_token or ''}",
                "Content-Type": "application/json",
            }
            mutation = {
                "query": "mutation KermionPushBundle($file: String!) { stixBundlePush(content: $file) }",
                "variables": {"file": json.dumps(bundle_dict, ensure_ascii=False)},
            }
            if http_post is not None:
                remote_resp = http_post(endpoint_url, headers, mutation)
            else:
                import requests

                try:
                    resp = requests.post(endpoint_url, headers=headers, json=mutation, timeout=20, allow_redirects=False)
                    resp.raise_for_status()
                    remote_resp = resp.json()
                except Exception as exc:
                    safe_msg = str(exc).replace(api_token or "", "[REDACTED]") if api_token else str(exc)
                    raise RuntimeError(f"OpenCTI GraphQL push failed: {safe_msg}") from None

        store.append_audit(
            event_type="tip_opencti_pushed",
            actor="bridge:opencti",
            payload={
                "tlp": eff_tlp.value,
                "exported_indicators": exported_ind,
                "exported_knowledge": exported_know,
                "skipped_hygiene": len(skipped_hygiene),
                "skipped_decay": len(skipped_decay),
                "skipped_revoked_fp": len(skipped_fp),
                "payload_sha256": payload_sha,
            },
            investigation_id=inv.id,
        )
        return TIPPushResult(
            platform="opencti",
            investigation_id=inv.id,
            tlp_level=eff_tlp.value,
            active_only=active_only,
            min_decay_score=float(min_decay_score),
            exported_indicators=exported_ind,
            exported_knowledge_objects=exported_know,
            exported_relationships=exported_rels,
            exported_sightings=exported_sights,
            skipped_hygiene=skipped_hygiene,
            skipped_decay=skipped_decay,
            skipped_revoked_fp=skipped_fp,
            payload_sha256=payload_sha,
            payload=bundle_dict,
            remote_push_response=remote_resp,
        )

    # ------------------------------------------------------------------
    # MISP (Event/Attribute + Sighting + Warninglist) — PULL
    # ------------------------------------------------------------------
    def pull_misp_event(
        self,
        store: DualGraphStore,
        investigation_id: str,
        event_or_json: str | dict[str, Any],
        *,
        source_name: str = "misp_event",
        admiralty_reliability: str = "B",
        tlp_override: TLPLevel | None = None,
    ) -> TIPPullResult:
        """Import a MISP Event JSON (Attributes, Objects, Galaxy Tags, Sightings) into Dual-Graph."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        raw = json.loads(event_or_json) if isinstance(event_or_json, str) else dict(event_or_json)
        ev = raw["Event"] if isinstance(raw.get("Event"), dict) else raw
        if not isinstance(ev, dict):
            raise ValueError("Invalid MISP Event JSON.")

        info = str(ev.get("info") or "MISP Event")
        ev_uuid = str(ev.get("uuid") or canonical_json_sha256(ev)[:16])
        tags = list(ev.get("Tag") or [])
        eff_tlp = tlp_override or _extract_tlp_from_misp_tags(tags, fallback=inv.tlp_level)

        entities_payload: list[dict[str, Any]] = []
        relationships_payload: list[dict[str, Any]] = []
        pending_sightings: list[dict[str, Any]] = []
        seen_ent_keys: set[tuple[str, str]] = set()
        attr_uuid_to_ref: dict[str, tuple[EntityType, str]] = {}

        def _add_ent(
            et: EntityType,
            val: str,
            *,
            disp: str = "confirmed_ioc",
            attrs: dict[str, Any] | None = None,
            attr_uuid: str = "",
        ) -> None:
            norm = normalize_entity_value(et, val)
            if not norm:
                return
            if attr_uuid:
                attr_uuid_to_ref[attr_uuid] = (et, norm)
            k = (et.value, norm)
            if k not in seen_ent_keys:
                seen_ent_keys.add(k)
                entities_payload.append(
                    {
                        "entity_type": et.value,
                        "value": norm,
                        "disposition": disp,
                        "attributes": dict(attrs or {}),
                    }
                )

        # Extract ATT&CK / Threat Actor / Malware from MISP Galaxy Tags
        for tag in tags:
            tname = str(tag.get("name") if isinstance(tag, dict) else tag).strip()
            for tid in _ATTACK_ID_RE.findall(tname):
                _add_ent(EntityType.ATTACK_PATTERN, tid.upper(), attrs={"misp_tag": tname})
            low = tname.lower()
            if "misp-galaxy:threat-actor=" in low or "misp-galaxy:mitre-intrusion-set=" in low:
                m = re.search(r'="([^"]+)"', tname)
                if m:
                    _add_ent(EntityType.INTRUSION_SET, m.group(1).split(" - ")[0].strip(), attrs={"misp_tag": tname})
            elif "misp-galaxy:malware=" in low or "misp-galaxy:malpedia=" in low:
                m = re.search(r'="([^"]+)"', tname)
                if m:
                    _add_ent(EntityType.MALWARE, m.group(1).split(" - ")[0].strip(), attrs={"misp_tag": tname})

        # Gather all top-level + MISP Object attributes
        all_attrs: list[dict[str, Any]] = [a for a in (ev.get("Attribute") or []) if isinstance(a, dict)]
        for obj in ev.get("Object") or []:
            if isinstance(obj, dict):
                for oa in obj.get("Attribute") or []:
                    if isinstance(oa, dict):
                        all_attrs.append(oa)

        def _parse_sighting_list(s_list: list[Any], et: EntityType, norm_val: str) -> None:
            for sg in s_list or []:
                if not isinstance(sg, dict):
                    continue
                code = str(sg.get("type", "0")).strip()
                stype = "false_positive" if code == "1" else ("expiration" if code == "2" else "positive")
                raw_ts = sg.get("date_sighting") or sg.get("timestamp")
                if raw_ts is not None and str(raw_ts).isdigit():
                    obs_iso = datetime.fromtimestamp(int(raw_ts), tz=timezone.utc).isoformat()
                else:
                    obs_iso = parse_utc_iso(str(raw_ts) if raw_ts else None).isoformat()
                pending_sightings.append(
                    {
                        "entity_type": et,
                        "value": norm_val,
                        "sighting_type": stype,
                        "observed_at": obs_iso,
                        "source_name": str(sg.get("source") or source_name),
                        "note": str(sg.get("comment") or f"MISP sighting type={code}"),
                    }
                )

        for attr in all_attrs:
            atype = str(attr.get("type") or "").strip().lower()
            aval = str(attr.get("value") or "").strip()
            if not aval:
                continue
            to_ids = bool(attr.get("to_ids", True))
            disp = "confirmed_ioc" if to_ids else "hunting_lead"
            auuid = str(attr.get("uuid") or "")
            meta = {
                "misp_uuid": auuid,
                "misp_category": str(attr.get("category") or ""),
                "misp_comment": str(attr.get("comment") or ""),
                "to_ids": to_ids,
            }

            if atype in _MISP_TO_ENTITY_TYPE:
                et = _MISP_TO_ENTITY_TYPE[atype]
                _add_ent(et, aval, disp=disp, attrs=meta, attr_uuid=auuid)
                _parse_sighting_list(attr.get("Sighting") or [], et, normalize_entity_value(et, aval))
            elif atype == "ip-dst|port" and "|" in aval:
                ip_part, port_part = aval.split("|", 1)
                _add_ent(EntityType.IP, ip_part, disp=disp, attrs={**meta, "port": port_part}, attr_uuid=auuid)
                _parse_sighting_list(attr.get("Sighting") or [], EntityType.IP, normalize_entity_value(EntityType.IP, ip_part))
            elif atype == "domain|ip" and "|" in aval:
                dom_part, ip_part = aval.split("|", 1)
                _add_ent(EntityType.DOMAIN, dom_part, disp=disp, attrs=meta, attr_uuid=auuid)
                _add_ent(EntityType.IP, ip_part, disp=disp, attrs=meta)
                relationships_payload.append(
                    {
                        "source_type": "domain",
                        "source_value": normalize_entity_value(EntityType.DOMAIN, dom_part),
                        "rel_type": "resolves_to",
                        "target_type": "ip",
                        "target_value": normalize_entity_value(EntityType.IP, ip_part),
                    }
                )
            elif atype == "filename|sha256" and "|" in aval:
                fname, sha_part = aval.split("|", 1)
                _add_ent(EntityType.SHA256, sha_part, disp=disp, attrs={**meta, "filename": fname}, attr_uuid=auuid)
                _parse_sighting_list(attr.get("Sighting") or [], EntityType.SHA256, normalize_entity_value(EntityType.SHA256, sha_part))

        # Event-level Sightings referencing attribute_uuid
        for sg in ev.get("Sighting") or []:
            if not isinstance(sg, dict):
                continue
            ref = attr_uuid_to_ref.get(str(sg.get("attribute_uuid") or ""))
            if ref:
                _parse_sighting_list([sg], ref[0], ref[1])

        facts = [
            f"Pulled MISP Event '{info}' (uuid={ev_uuid}, TLP:{eff_tlp.value}): "
            f"{len(entities_payload)} entities, {len(relationships_payload)} relationships, "
            f"{len(pending_sightings)} sightings."
        ]

        kernel = SidecarInvestigationKernel(store=store)
        rec_out = kernel.record_evidence(
            investigation_id=inv.id,
            source_name=source_name,
            provider_family="misp",
            admiralty_reliability=admiralty_reliability,
            tlp_level=eff_tlp,
            network_zone="external",
            query_ref=f"misp://event/{ev_uuid}",
            facts=facts,
            raw_payload=raw,
            entities=entities_payload,
            relationships=relationships_payload,
        )

        sightings_saved = 0
        revoked_count = 0
        for s_item in pending_sightings:
            ent = store.get_entity_by_value(s_item["entity_type"], s_item["value"])
            if ent is not None:
                store.record_entity_sighting(
                    entity_id=ent.id,
                    sighting_type=s_item["sighting_type"],
                    source_name=s_item["source_name"],
                    investigation_id=inv.id,
                    confidence=85,
                    note=s_item["note"],
                    observed_at=s_item["observed_at"],
                )
                sightings_saved += 1
                if s_item["sighting_type"] in ("false_positive", "expiration"):
                    revoked_count += 1

        return TIPPullResult(
            platform="misp",
            investigation_id=inv.id,
            source_name=source_name,
            tlp_level=eff_tlp.value,
            receipt_id=rec_out["receipt_id"],
            receipt_sha256=rec_out["receipt_sha256"],
            entities_imported=rec_out["entities_recorded"],
            relationships_imported=rec_out["relationships_recorded"],
            sightings_imported=sightings_saved,
            revoked_indicators_flagged=revoked_count,
            hygiene_interventions=len(rec_out["hygiene_interventions"]),
            prompt_injection_hit=bool(rec_out["prompt_injection_hit"]),
        )

    # ------------------------------------------------------------------
    # MISP (Event/Attribute + Warninglist + Decay Gate) — PUSH
    # ------------------------------------------------------------------
    def push_misp_event(
        self,
        store: DualGraphStore,
        investigation_id: str,
        *,
        active_only: bool = True,
        min_decay_score: float = 60.0,
        target_tlp: TLPLevel | None = None,
        include_hunting_leads: bool = False,
        as_of_utc: datetime | None = None,
        warninglist_paths: list[str | Path] | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        http_post: HttpCallable | None = None,
    ) -> TIPPushResult:
        """Export a Hygiene-, MISP-Warninglist-, TLP-, and Decay-gated MISP Event JSON."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")

        eff_tlp = self._enforce_push_tlp(inv.tlp_level, target_tlp)
        now = as_of_utc.astimezone(timezone.utc) if as_of_utc is not None else datetime.now(timezone.utc)
        hygiene = self._build_hygiene(warninglist_paths)

        entities = store.get_investigation_entities(inv.id)
        receipts = store.get_investigation_receipts(inv.id)
        sightings_by_ent = store.get_investigation_sightings(inv.id)
        receipt_ref_str = ", ".join(f"{r.source_name}:{r.content_sha256[:12]}" for r in receipts[:5]) or "kermion:local"

        misp_tags: list[dict[str, str]] = [
            {"name": MISP_TLP_TAG_MAP[eff_tlp]},
            {"name": f"kermion:investigation-id=\"{inv.id}\""},
        ]
        misp_attributes: list[dict[str, Any]] = []
        skipped_hygiene: list[dict[str, str]] = []
        skipped_decay: list[dict[str, Any]] = []
        skipped_fp: list[dict[str, Any]] = []
        exported_ind = 0
        exported_know = 0
        exported_sights = 0

        for ent in entities:
            # Re-evaluate against Pivot Hygiene + MISP Warninglists
            verdict = hygiene.evaluate(ent.entity_type, ent.canonical_value, ent.attributes)
            if ent.hygiene_status != HygieneAction.ALLOW or verdict.action != HygieneAction.ALLOW:
                skipped_hygiene.append(
                    {
                        "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                        "action": verdict.action.value if verdict.action != HygieneAction.ALLOW else ent.hygiene_status.value,
                        "reason": verdict.reason if verdict.action != HygieneAction.ALLOW else str(ent.hygiene_reason or "hygiene_blocked"),
                    }
                )
                continue

            sights = sightings_by_ent.get(ent.id, [])
            assess = self.decay.evaluate_entity(ent, sights, as_of_utc=now, min_blocking_score=min_decay_score)

            if assess.status == "revoked_fp":
                skipped_fp.append(
                    {
                        "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                        "reason": assess.revocation_reason or "false_positive",
                    }
                )
                continue

            # Map strategic knowledge to MISP Galaxy tags
            if ent.entity_type == EntityType.ATTACK_PATTERN:
                misp_tags.append({"name": f'misp-galaxy:mitre-attack-pattern="{ent.canonical_value}"'})
                exported_know += 1
                continue
            if ent.entity_type == EntityType.INTRUSION_SET:
                misp_tags.append({"name": f'misp-galaxy:threat-actor="{ent.canonical_value}"'})
                exported_know += 1
                continue
            if ent.entity_type == EntityType.MALWARE:
                misp_tags.append({"name": f'misp-galaxy:malware="{ent.canonical_value}"'})
                exported_know += 1
                continue

            if ent.entity_type not in _ENTITY_TO_MISP_ATTR:
                continue

            is_vuln_ctx = ent.entity_type in (EntityType.CVE, EntityType.ASN)
            if not is_vuln_ctx:
                if active_only and (assess.status != "active" or assess.decay_score < float(min_decay_score)):
                    skipped_decay.append(
                        {
                            "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                            "decay_score": assess.decay_score,
                            "status": assess.status,
                            "valid_until": assess.valid_until,
                        }
                    )
                    continue
                if not assess.is_confirmed_ioc and not include_hunting_leads:
                    skipped_decay.append(
                        {
                            "entity": f"{ent.entity_type.value}:{ent.canonical_value}",
                            "decay_score": assess.decay_score,
                            "status": "uncorroborated_hunting_lead",
                            "valid_until": assess.valid_until,
                        }
                    )
                    continue

            misp_type, misp_cat = _ENTITY_TO_MISP_ATTR[ent.entity_type]
            attr_uuid = str(uuid.uuid5(uuid.NAMESPACE_URL, f"kermion:{inv.id}:{ent.entity_type.value}:{ent.canonical_value}"))
            attr_sights: list[dict[str, Any]] = []
            for sg in sights:
                stype = str(sg.get("sighting_type") or "positive").lower()
                code = "1" if stype == "false_positive" else ("2" if stype == "expiration" else "0")
                obs_dt = parse_utc_iso(sg.get("observed_at"), fallback=now)
                attr_sights.append(
                    {
                        "type": code,
                        "source": str(sg.get("source_name") or "kermion"),
                        "date_sighting": str(int(obs_dt.timestamp())),
                        "comment": str(sg.get("note") or ""),
                    }
                )
                exported_sights += 1

            misp_attributes.append(
                {
                    "uuid": attr_uuid,
                    "type": misp_type,
                    "category": misp_cat,
                    "value": ent.canonical_value,
                    "to_ids": bool(assess.active_for_blocking and not is_vuln_ctx),
                    "first_seen": ent.first_observed_at,
                    "last_seen": assess.anchor_utc,
                    "decay_score": round(assess.decay_score, 2),
                    "decay_profile": assess.profile_id,
                    "valid_until": assess.valid_until,
                    "comment": f"Kermion decay={round(assess.decay_score, 1)} receipts=[{receipt_ref_str}]",
                    "Sighting": attr_sights,
                }
            )
            if is_vuln_ctx:
                exported_know += 1
            else:
                exported_ind += 1

        distribution_id = "0" if eff_tlp in (TLPLevel.RED, TLPLevel.AMBER_STRICT) else ("1" if eff_tlp == TLPLevel.AMBER else "3")
        event_doc: dict[str, Any] = {
            "Event": {
                "uuid": inv.id,
                "info": f"Kermion: {inv.title}",
                "date": now.strftime("%Y-%m-%d"),
                "threat_level_id": "2",
                "analysis": "2",
                "distribution": distribution_id,
                "Tag": misp_tags,
                "Attribute": misp_attributes,
            }
        }
        payload_sha = canonical_json_sha256(event_doc)

        remote_resp: dict[str, Any] | None = None
        if base_url:
            target_url = base_url.rstrip("/") + "/events/add"
            _validate_tip_endpoint_url(target_url, eff_tlp)
            headers = {
                "Authorization": api_key or "",
                "Accept": "application/json",
                "Content-Type": "application/json",
            }
            if http_post is not None:
                remote_resp = http_post(target_url, headers, event_doc)
            else:
                import requests

                try:
                    resp = requests.post(target_url, headers=headers, json=event_doc, timeout=20, allow_redirects=False)
                    resp.raise_for_status()
                    remote_resp = resp.json()
                except Exception as exc:
                    safe_msg = str(exc).replace(api_key or "", "[REDACTED]") if api_key else str(exc)
                    raise RuntimeError(f"MISP API push failed: {safe_msg}") from None

        store.append_audit(
            event_type="tip_misp_pushed",
            actor="bridge:misp",
            payload={
                "tlp": eff_tlp.value,
                "exported_indicators": exported_ind,
                "exported_knowledge": exported_know,
                "skipped_hygiene": len(skipped_hygiene),
                "skipped_decay": len(skipped_decay),
                "skipped_revoked_fp": len(skipped_fp),
                "payload_sha256": payload_sha,
            },
            investigation_id=inv.id,
        )
        return TIPPushResult(
            platform="misp",
            investigation_id=inv.id,
            tlp_level=eff_tlp.value,
            active_only=active_only,
            min_decay_score=float(min_decay_score),
            exported_indicators=exported_ind,
            exported_knowledge_objects=exported_know,
            exported_relationships=0,
            exported_sightings=exported_sights,
            skipped_hygiene=skipped_hygiene,
            skipped_decay=skipped_decay,
            skipped_revoked_fp=skipped_fp,
            payload_sha256=payload_sha,
            payload=event_doc,
            remote_push_response=remote_resp,
        )
