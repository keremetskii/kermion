"""Vendor-Grade UNC Intrusion-Set Cluster Lifecycle, Weighted Diamond Scoring & Semantic Diffing (CF-087, CF-089).

Solves Pain Point P5 (Vendor Attribution Churn, Commodity Tooling Conflation & Diamond Scaling):
  - **First-Class `UNC-xxxx` Living Clusters:** Group multiple investigations spanning months
    without forcing premature APT/FIN attribution.
  - **Weighted Diamond Overlap Scoring:** Evaluates overlap across Infrastructure, Capability,
    Victimology, and TTPs — giving high weight to rare certificates/JA4/favicons/dedicated IPs/
    custom backdoors/unique watermarks, **zero weight** to Cloudflare/CDNs/sinkholes/commercial
    VPS ASNs/SOHO ORB relays, and **heavily discounting** commodity tooling (`Cobalt Strike`,
    `LummaC2`, `AsyncRAT`, `Remcos`, `Sliver`, `RansomHub`, cracked CS watermarks).
  - **Anti-Premature-Conflation Gate:** Refuses automatic merge recommendations whenever overlap
    lacks a non-commodity, non-shared-infra anchor — preventing false merges across MaaS/RaaS
    affiliates or opportunistic N-day scanners.
  - **Audited Lifecycle Transitions:** `merge`, `split`, and `graduate` (`UNC -> APT/FIN`) mint
    immutable SHA-256 rationale records in `unc_cluster_transitions` and `audit_ledger`.
  - **Living Actor Semantic Diffing (`diff_cluster_profile`, CF-089):** "Git Diff for Threat
    Actors" computing exact deltas (new/retired IPs, domains, ASNs, certs, malware, TTPs, CVEs,
    target sectors) with provenance links.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any

from .hygiene import CDN_ASNS, COMMERCIAL_VPS_SHARED_ASNS, is_commercial_vps_asn
from .models import EntityType, HygieneAction, utcnow_iso
from .storage import DualGraphStore


# Commodity / MaaS / RaaS / open-source tooling shared across hundreds of unrelated operators.
# Sharing a commodity tool name alone MUST NEVER trigger a UNC cluster merge!
COMMODITY_CAPABILITY_NAMES: frozenset[str] = frozenset(
    {
        "cobalt strike",
        "cobalt_strike",
        "cs beacon",
        "sliver",
        "havoc",
        "asyncrat",
        "dcrat",
        "venomrat",
        "remcos",
        "remcosrat",
        "lumma",
        "lummac2",
        "lumma stealer",
        "vidar",
        "vidar 2.0",
        "stealc",
        "rhadamanthys",
        "redline",
        "metastealer",
        "evilginx",
        "evilginx3",
        "tycoon2fa",
        "salty2fa",
        "ransomhub",
        "akira",
        "qilin",
        "lockbit",
        "mimikatz",
        "rclone",
        "anydesk",
        "screenconnect",
        "meshagent",
        "netsupport",
        "guloader",
    }
)

# Publicly leaked / cracked Cobalt Strike watermarks (shared across unrelated actors)
LEAKED_WATERMARKS: frozenset[str] = frozenset(
    {"0", "0x00000000", "305419896", "1359593325", "987654321", "1580103824"}
)

# Ubiquitous ATT&CK techniques seen in >40% of intrusions (low attribution diagnosticity alone)
UBIQUITOUS_TTPS: frozenset[str] = frozenset(
    {
        "T1059.001",
        "T1059.003",
        "T1071.001",
        "T1027",
        "T1566.001",
        "T1566.002",
        "T1105",
        "T1082",
        "T1204.002",
        "T1078",
    }
)

_SECTOR_KEYWORDS: dict[str, tuple[str, ...]] = {
    "financial": ("bank", "finance", "fintech", "payment", "swift", "cfo"),
    "telecom": ("telecom", "telco", "isp", "carrier", "mobile"),
    "government": ("government", "ministry", "embassy", "defense", "military", "diplomat"),
    "healthcare": ("health", "hospital", "pharma", "clinic", "biotech"),
    "energy_critical_infra": ("energy", "grid", "utility", "oil", "water", "scada", "ics"),
    "technology_saas": ("saas", "cloud", "software", "tech", "semiconductor", "developer"),
}


def _is_commodity_malware(name: str) -> bool:
    low = name.strip().lower()
    if low in COMMODITY_CAPABILITY_NAMES:
        return True
    return any(tok in low for tok in ("cobalt strike", "lumma", "vidar", "asyncrat", "remcos", "sliver", "havoc", "ransomhub", "tycoon2fa", "evilginx"))


def _is_shared_or_orb_ip(attrs: dict[str, Any], hygiene_reason: str | None) -> bool:
    asn = str(attrs.get("asn") or attrs.get("as_number") or "")
    org = str(attrs.get("org") or attrs.get("shodan_org") or attrs.get("as_owner") or "")
    tags = " ".join(str(x).lower() for x in (attrs.get("tags") or [])) if isinstance(attrs.get("tags"), list) else ""
    role = str(attrs.get("infra_role") or attrs.get("role") or "").lower()
    if is_commercial_vps_asn(asn=asn, org=org):
        return True
    if bool(attrs.get("is_orb_relay")) or bool(attrs.get("shared_proxy")) or bool(attrs.get("ephemeral_vps")):
        return True
    # Inspect explicit attributes/tags/roles only — never match positive words like "passed CDN checks" in hygiene_reason!
    blob = f"{tags} {role}"
    return any(k in blob for k in ("orb", "soho", "residential", "vpn_exit", "mullvad", "tor_exit", "shared_vps"))


def _is_shared_asn(asn_val: str) -> bool:
    norm = asn_val.strip().upper()
    if not norm.startswith("AS") and norm.isdigit():
        norm = f"AS{norm}"
    return norm in CDN_ASNS or norm in COMMERCIAL_VPS_SHARED_ASNS


@dataclass
class ClusterProfileSnapshot:
    cluster_id: str
    cluster_code: str
    captured_at: str
    case_ids: list[str]
    dedicated_ips: set[str] = field(default_factory=set)
    shared_or_orb_ips: set[str] = field(default_factory=set)
    domains: set[str] = field(default_factory=set)
    dedicated_asns: set[str] = field(default_factory=set)
    certificates: set[str] = field(default_factory=set)
    ja4_jarm: set[str] = field(default_factory=set)
    favicons: set[str] = field(default_factory=set)
    custom_malware: set[str] = field(default_factory=set)
    commodity_malware: set[str] = field(default_factory=set)
    file_hashes: set[str] = field(default_factory=set)
    custom_watermarks_and_campaigns: set[str] = field(default_factory=set)
    leaked_watermarks: set[str] = field(default_factory=set)
    exfil_channels: set[str] = field(default_factory=set)
    ttps: set[str] = field(default_factory=set)
    cves: set[str] = field(default_factory=set)
    sectors: set[str] = field(default_factory=set)
    provenance_by_artifact: dict[str, list[str]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_id": self.cluster_id,
            "cluster_code": self.cluster_code,
            "captured_at": self.captured_at,
            "case_ids": list(self.case_ids),
            "infrastructure": {
                "dedicated_ips": sorted(self.dedicated_ips),
                "shared_or_orb_ips": sorted(self.shared_or_orb_ips),
                "domains": sorted(self.domains),
                "dedicated_asns": sorted(self.dedicated_asns),
                "certificates": sorted(self.certificates),
                "ja4_jarm": sorted(self.ja4_jarm),
                "favicons": sorted(self.favicons),
            },
            "capability": {
                "custom_malware": sorted(self.custom_malware),
                "commodity_malware": sorted(self.commodity_malware),
                "file_hashes": sorted(self.file_hashes),
                "custom_watermarks_and_campaigns": sorted(self.custom_watermarks_and_campaigns),
                "leaked_watermarks": sorted(self.leaked_watermarks),
                "exfil_channels": sorted(self.exfil_channels),
            },
            "victimology": {
                "cves": sorted(self.cves),
                "sectors": sorted(self.sectors),
            },
            "ttps": sorted(self.ttps),
        }


@dataclass
class DiamondOverlapScore:
    cluster_a: str
    cluster_b: str
    total_score: float  # 0.0 .. 1.0
    infrastructure_score: float
    capability_score: float
    victimology_score: float
    ttp_score: float
    high_signal_anchor_count: int
    merge_eligible: bool
    recommendation: str  # MERGE_RECOMMENDED | MONITOR_OVERLAP | DO_NOT_MERGE_CONFLATION_RISK
    matched_high_signal: list[dict[str, Any]] = field(default_factory=list)
    discounted_commodity_or_shared: list[dict[str, Any]] = field(default_factory=list)
    conflation_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_a": self.cluster_a,
            "cluster_b": self.cluster_b,
            "total_score": round(self.total_score, 4),
            "quadrant_scores": {
                "infrastructure": round(self.infrastructure_score, 4),
                "capability": round(self.capability_score, 4),
                "victimology": round(self.victimology_score, 4),
                "ttps": round(self.ttp_score, 4),
            },
            "high_signal_anchor_count": self.high_signal_anchor_count,
            "merge_eligible": self.merge_eligible,
            "recommendation": self.recommendation,
            "matched_high_signal": self.matched_high_signal,
            "discounted_commodity_or_shared": self.discounted_commodity_or_shared,
            "conflation_warnings": self.conflation_warnings,
        }


@dataclass
class ClusterSemanticDiff:
    cluster_code: str
    from_label: str
    to_label: str
    added: dict[str, list[dict[str, Any]]]
    retired: dict[str, list[dict[str, Any]]]
    has_changes: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "cluster_code": self.cluster_code,
            "from_label": self.from_label,
            "to_label": self.to_label,
            "has_changes": self.has_changes,
            "added": self.added,
            "retired": self.retired,
        }

    def to_markdown(self) -> str:
        lines = [
            f"## Living Actor Semantic Diff: `{self.cluster_code}` (`{self.from_label}` -> `{self.to_label}`)",
            "",
        ]
        for dim in ("dedicated_ips", "domains", "dedicated_asns", "certificates", "ja4_jarm", "custom_malware", "file_hashes", "ttps", "cves", "sectors"):
            adds = self.added.get(dim) or []
            rets = self.retired.get(dim) or []
            if not adds and not rets:
                continue
            lines.append(f"### {dim}")
            for a in adds:
                prov = ", ".join(a.get("provenance") or []) or "local"
                lines.append(f"- **`+`** `{a['value']}` *(receipts: {prov})*")
            for r in rets:
                prov = ", ".join(r.get("provenance") or []) or "local"
                lines.append(f"- **`-`** `{r['value']}` *(prior receipts: {prov})*")
            lines.append("")
        if not self.has_changes:
            lines.append("_No semantic infrastructure, capability, TTP, or victimology changes detected._\n")
        return "\n".join(lines)


class UNCClusterManager:
    """Manages vendor-grade UNC intrusion-set lifecycles with anti-conflation Diamond scoring."""

    def __init__(self, store: DualGraphStore, *, merge_threshold: float = 0.55) -> None:
        self.store = store
        self.merge_threshold = float(merge_threshold)

    def _resolve_cluster(self, cluster_ref: str) -> dict[str, Any]:
        cl = self.store.get_unc_cluster(cluster_ref)
        if not cl:
            raise ValueError(f"UNC cluster '{cluster_ref}' not found.")
        return cl

    def create_cluster(
        self,
        *,
        cluster_code: str | None = None,
        summary: str = "",
        motivation: str = "Unknown",
        investigation_ids: list[str] | None = None,
        actor: str = "analyst",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if not cluster_code:
            existing = self.store.list_unc_clusters()
            next_num = 1001 + len(existing)
            while self.store.get_unc_cluster(f"UNC-{next_num}") is not None:
                next_num += 1
            cluster_code = f"UNC-{next_num}"
        cl = self.store.create_unc_cluster(
            cluster_code=cluster_code,
            summary=summary,
            motivation=motivation,
            metadata=metadata,
        )
        attached: list[str] = []
        for iid in investigation_ids or []:
            inv = self.store.get_investigation(iid)
            if not inv:
                raise ValueError(f"Investigation '{iid}' not found.")
            self.store.attach_case_to_unc_cluster(cl["id"], inv.id, rationale="Initial cluster seed", attached_by=actor)
            attached.append(inv.id)
        self.store.record_unc_transition(
            source_cluster_id=cl["id"],
            transition_type="create",
            rationale=summary or f"Created cluster {cl['cluster_code']}",
            actor=actor,
            details={"initial_cases": attached},
        )
        return {**cl, "case_ids": attached}

    def attach_investigation(
        self,
        cluster_ref: str,
        investigation_id: str,
        *,
        rationale: str = "",
        actor: str = "analyst",
    ) -> dict[str, Any]:
        cl = self._resolve_cluster(cluster_ref)
        inv = self.store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")
        link = self.store.attach_case_to_unc_cluster(cl["id"], inv.id, rationale=rationale, attached_by=actor)
        tr = self.store.record_unc_transition(
            source_cluster_id=cl["id"],
            transition_type="attach_case",
            rationale=rationale or f"Attached investigation {inv.id[:8]} ({inv.title})",
            actor=actor,
            details={"investigation_id": inv.id, "title": inv.title},
        )
        return {
            "cluster_code": cl["cluster_code"],
            "cluster_id": cl["id"],
            "attachment": link,
            "transition": tr,
            "case_ids": self.store.get_unc_cluster_case_ids(cl["id"]),
        }

    def capture_profile_snapshot(
        self,
        cluster_ref: str,
        *,
        investigation_ids_override: list[str] | None = None,
    ) -> ClusterProfileSnapshot:
        """Build a provenance-linked Diamond Model profile across all investigations in a cluster."""
        cl = self._resolve_cluster(cluster_ref)
        case_ids = list(investigation_ids_override) if investigation_ids_override is not None else self.store.get_unc_cluster_case_ids(cl["id"])
        snap = ClusterProfileSnapshot(
            cluster_id=cl["id"],
            cluster_code=cl["cluster_code"],
            captured_at=utcnow_iso(),
            case_ids=case_ids,
        )

        def _add_prov(key: str, ref: str) -> None:
            lst = snap.provenance_by_artifact.setdefault(key, [])
            if ref not in lst:
                lst.append(ref)

        for iid in case_ids:
            inv = self.store.get_investigation(iid)
            if not inv:
                continue
            receipts = self.store.get_investigation_receipts(iid, include_retracted=False)
            r_tag = f"case:{iid[:8]}" + (f"/rcpt:{receipts[0].content_sha256[:10]}" if receipts else "")

            # Infer target sectors from investigation title/objective
            obj_low = f"{inv.title} {inv.objective}".lower()
            for sec, kws in _SECTOR_KEYWORDS.items():
                if any(kw in obj_low for kw in kws):
                    snap.sectors.add(sec)
                    _add_prov(f"sector:{sec}", r_tag)

            for ent in self.store.get_investigation_entities(iid):
                if ent.hygiene_status != HygieneAction.ALLOW:
                    continue
                attrs = ent.attributes or {}
                et = ent.entity_type
                val = ent.canonical_value

                # Extract MACO / C2 custom campaign_id / build_id / watermark / target_sector attributes
                for attr_key in ("watermark", "cs_watermark", "campaign_id", "build_id", "assigned_name", "rc4_key", "mutex"):
                    raw_v = attrs.get(attr_key)
                    if raw_v is None:
                        continue
                    vals = raw_v if isinstance(raw_v, list) else [raw_v]
                    for item in vals:
                        s_item = str(item).strip()
                        if not s_item:
                            continue
                        if attr_key in ("watermark", "cs_watermark") and s_item.lower() in LEAKED_WATERMARKS:
                            snap.leaked_watermarks.add(s_item)
                        else:
                            tok = f"{attr_key}:{s_item.lower()}"
                            snap.custom_watermarks_and_campaigns.add(tok)
                            _add_prov(tok, r_tag)

                if attrs.get("target_sector"):
                    sec_v = str(attrs["target_sector"]).strip().lower()
                    snap.sectors.add(sec_v)
                    _add_prov(f"sector:{sec_v}", r_tag)

                if et == EntityType.IP:
                    if _is_shared_or_orb_ip(attrs, ent.hygiene_reason):
                        snap.shared_or_orb_ips.add(val)
                    else:
                        snap.dedicated_ips.add(val)
                        _add_prov(f"ip:{val}", r_tag)
                elif et == EntityType.DOMAIN:
                    snap.domains.add(val)
                    _add_prov(f"domain:{val}", r_tag)
                elif et == EntityType.ASN:
                    if not _is_shared_asn(val):
                        snap.dedicated_asns.add(val)
                        _add_prov(f"asn:{val}", r_tag)
                elif et == EntityType.CERTIFICATE:
                    snap.certificates.add(val)
                    _add_prov(f"cert:{val}", r_tag)
                elif et == EntityType.JA4_FINGERPRINT:
                    snap.ja4_jarm.add(val)
                    _add_prov(f"ja4:{val}", r_tag)
                elif et == EntityType.FAVICON_HASH:
                    snap.favicons.add(val)
                    _add_prov(f"favicon:{val}", r_tag)
                elif et == EntityType.MALWARE:
                    if _is_commodity_malware(val):
                        snap.commodity_malware.add(val.lower())
                    else:
                        snap.custom_malware.add(val.lower())
                        _add_prov(f"malware:{val.lower()}", r_tag)
                elif et == EntityType.SHA256:
                    snap.file_hashes.add(val)
                    _add_prov(f"sha256:{val}", r_tag)
                elif et in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK, EntityType.CRYPTO_WALLET):
                    tok = f"{et.value}:{val}"
                    snap.exfil_channels.add(tok)
                    _add_prov(tok, r_tag)
                elif et == EntityType.ATTACK_PATTERN:
                    snap.ttps.add(val.upper())
                    _add_prov(f"ttp:{val.upper()}", r_tag)
                elif et == EntityType.CVE:
                    snap.cves.add(val.upper())
                    _add_prov(f"cve:{val.upper()}", r_tag)

        return snap

    def score_overlap(self, cluster_a_ref: str, cluster_b_ref: str) -> DiamondOverlapScore:
        """Compute weighted Diamond overlap score with anti-commodity-conflation gate."""
        sa = self.capture_profile_snapshot(cluster_a_ref)
        sb = self.capture_profile_snapshot(cluster_b_ref)
        return self.score_profile_overlap(sa, sb)

    def score_profile_overlap(
        self,
        sa: ClusterProfileSnapshot,
        sb: ClusterProfileSnapshot,
    ) -> DiamondOverlapScore:
        high_matches: list[dict[str, Any]] = []
        discounted: list[dict[str, Any]] = []
        warnings: list[str] = []

        # 1. INFRASTRUCTURE QUADRANT (max 0.55)
        infra = 0.0
        for label, shared_set, weight in (
            ("certificate", sa.certificates & sb.certificates, 0.35),
            ("ja4_jarm", sa.ja4_jarm & sb.ja4_jarm, 0.30),
            ("favicon_hash", sa.favicons & sb.favicons, 0.30),
            ("dedicated_ip", sa.dedicated_ips & sb.dedicated_ips, 0.35),
            ("domain", sa.domains & sb.domains, 0.35),
            ("dedicated_asn", sa.dedicated_asns & sb.dedicated_asns, 0.22),
        ):
            for val in sorted(shared_set):
                infra += weight
                high_matches.append({"quadrant": "infrastructure", "kind": label, "value": val, "weight": weight})
        infra = min(0.55, infra)

        shared_orb_overlap = sorted(sa.shared_or_orb_ips & sb.shared_or_orb_ips)
        for val in shared_orb_overlap:
            discounted.append({"quadrant": "infrastructure", "kind": "shared_vps_or_orb_ip", "value": val, "weight": 0.0})
        if shared_orb_overlap:
            warnings.append(
                f"Zeroed overlap on {len(shared_orb_overlap)} shared VPS/ORB IP(s) ({', '.join(shared_orb_overlap[:3])}) "
                "to prevent false conflation on multi-tenant/relay hosting."
            )

        # 2. CAPABILITY QUADRANT (max 0.55)
        cap = 0.0
        for label, shared_set, weight in (
            ("custom_malware", sa.custom_malware & sb.custom_malware, 0.45),
            ("sha256_hash", sa.file_hashes & sb.file_hashes, 0.40),
            ("unique_watermark_or_config", sa.custom_watermarks_and_campaigns & sb.custom_watermarks_and_campaigns, 0.40),
            ("exfil_channel", sa.exfil_channels & sb.exfil_channels, 0.45),
        ):
            for val in sorted(shared_set):
                cap += weight
                high_matches.append({"quadrant": "capability", "kind": label, "value": val, "weight": weight})

        comm_overlap = sorted(sa.commodity_malware & sb.commodity_malware)
        if comm_overlap:
            cap += 0.08  # Strictly capped commodity hint — cannot trigger merge alone!
            for val in comm_overlap:
                discounted.append({"quadrant": "capability", "kind": "commodity_malware", "value": val, "weight": 0.08})
            warnings.append(
                f"Discounted shared commodity/MaaS/RaaS tooling ({', '.join(comm_overlap)}) to <=0.08; "
                "commodity tooling overlap alone cannot justify UNC cluster merge."
            )

        leaked_wm_overlap = sorted(sa.leaked_watermarks & sb.leaked_watermarks)
        if leaked_wm_overlap:
            for val in leaked_wm_overlap:
                discounted.append({"quadrant": "capability", "kind": "leaked_watermark", "value": val, "weight": 0.0})
            warnings.append(
                f"Zeroed overlap on publicly leaked/cracked watermark(s) ({', '.join(leaked_wm_overlap)})."
            )
        cap = min(0.55, cap)

        # 3. VICTIMOLOGY QUADRANT (max 0.18 — supportive context only, never standalone attribution!)
        vic = 0.0
        cve_overlap = sorted(sa.cves & sb.cves)
        if cve_overlap:
            vic += min(0.10, 0.06 * len(cve_overlap))
            for val in cve_overlap:
                discounted.append({"quadrant": "victimology", "kind": "public_cve", "value": val, "weight": 0.06})
            if not high_matches:
                warnings.append(
                    f"Shared public CVE exploitation ({', '.join(cve_overlap[:3])}) is opportunistic noise without infra/capability anchors."
                )
        sec_overlap = sorted(sa.sectors & sb.sectors)
        if sec_overlap:
            vic += min(0.08, 0.05 * len(sec_overlap))
            for val in sec_overlap:
                discounted.append({"quadrant": "victimology", "kind": "target_sector", "value": val, "weight": 0.05})
        vic = min(0.18, vic)

        # 4. TTP QUADRANT (max 0.20 — rare TTPs carry higher weight than ubiquitous PowerShell/HTTPS)
        ttp_score = 0.0
        ttp_overlap = sorted(sa.ttps & sb.ttps)
        rare_ttps = [t for t in ttp_overlap if t not in UBIQUITOUS_TTPS]
        common_ttps = [t for t in ttp_overlap if t in UBIQUITOUS_TTPS]
        if rare_ttps:
            ttp_score += min(0.16, 0.06 * len(rare_ttps))
            if len(rare_ttps) >= 2:
                high_matches.append({"quadrant": "ttps", "kind": "rare_ttp_sequence", "value": ",".join(rare_ttps[:4]), "weight": round(min(0.16, 0.06 * len(rare_ttps)), 2)})
        if common_ttps:
            ttp_score += min(0.04, 0.02 * len(common_ttps))
            for t in common_ttps:
                discounted.append({"quadrant": "ttps", "kind": "ubiquitous_ttp", "value": t, "weight": 0.02})
        ttp_score = min(0.20, ttp_score)

        total = min(1.0, infra + cap + vic + ttp_score)
        non_commodity_infra_or_cap_anchors = sum(
            1 for m in high_matches if m["quadrant"] in ("infrastructure", "capability")
        )

        # Anti-Premature-Conflation Gate: require score >= threshold AND >= 1 high-signal non-commodity anchor!
        merge_eligible = (total >= self.merge_threshold) and (non_commodity_infra_or_cap_anchors >= 1)
        if merge_eligible:
            rec = "MERGE_RECOMMENDED"
        elif total >= 0.25 and non_commodity_infra_or_cap_anchors >= 1:
            rec = "MONITOR_OVERLAP"
        else:
            rec = "DO_NOT_MERGE_CONFLATION_RISK"
            if discounted and not warnings:
                warnings.append("Overlap consists only of low-diagnosticity/commodity signals.")

        return DiamondOverlapScore(
            cluster_a=sa.cluster_code,
            cluster_b=sb.cluster_code,
            total_score=total,
            infrastructure_score=infra,
            capability_score=cap,
            victimology_score=vic,
            ttp_score=ttp_score,
            high_signal_anchor_count=non_commodity_infra_or_cap_anchors,
            merge_eligible=merge_eligible,
            recommendation=rec,
            matched_high_signal=high_matches,
            discounted_commodity_or_shared=discounted,
            conflation_warnings=warnings,
        )

    def propose_cluster_merge(
        self,
        primary_ref: str,
        secondary_ref: str,
        *,
        rationale: str,
        actor: str = "analyst",
        execute: bool = False,
        force: bool = False,
    ) -> dict[str, Any]:
        """Score Diamond overlap and optionally execute an audited merge of secondary -> primary UNC cluster."""
        primary = self._resolve_cluster(primary_ref)
        secondary = self._resolve_cluster(secondary_ref)
        if primary["id"] == secondary["id"]:
            raise ValueError("Cannot merge a UNC cluster with itself.")

        overlap = self.score_overlap(primary["id"], secondary["id"])
        if not execute:
            return {
                "executed": False,
                "primary": primary["cluster_code"],
                "secondary": secondary["cluster_code"],
                "overlap": overlap.to_dict(),
            }

        if not overlap.merge_eligible and not force:
            raise ValueError(
                f"ANTI-CONFLATION GATE BLOCKED MERGE ({primary['cluster_code']} <- {secondary['cluster_code']}): "
                f"score={overlap.total_score:.2f} (< {self.merge_threshold:.2f}) or 0 non-commodity anchors. "
                f"Warnings: {'; '.join(overlap.conflation_warnings)}"
            )

        sec_cases = self.store.get_unc_cluster_case_ids(secondary["id"])
        for iid in sec_cases:
            self.store.attach_case_to_unc_cluster(
                primary["id"],
                iid,
                rationale=f"Merged from {secondary['cluster_code']}: {rationale}",
                attached_by=actor,
            )

        self.store.update_unc_cluster_state(
            secondary["id"],
            status="merged",
            metadata_patch={"merged_into": primary["cluster_code"], "merged_into_id": primary["id"]},
        )
        tr = self.store.record_unc_transition(
            source_cluster_id=secondary["id"],
            target_cluster_id=primary["id"],
            transition_type="merge",
            rationale=rationale,
            actor=actor,
            overlap_score=overlap.total_score,
            details={
                "primary_code": primary["cluster_code"],
                "secondary_code": secondary["cluster_code"],
                "moved_cases": sec_cases,
                "forced": bool(force and not overlap.merge_eligible),
                "matched_high_signal": overlap.matched_high_signal,
            },
        )
        return {
            "executed": True,
            "primary": primary["cluster_code"],
            "secondary": secondary["cluster_code"],
            "moved_cases": sec_cases,
            "overlap": overlap.to_dict(),
            "transition": tr,
        }

    def split_cluster(
        self,
        cluster_ref: str,
        *,
        split_investigation_ids: list[str],
        new_cluster_code: str,
        rationale: str,
        actor: str = "analyst",
        summary: str = "",
    ) -> dict[str, Any]:
        """Split selected cases out of an existing UNC cluster into a new audited child cluster."""
        parent = self._resolve_cluster(cluster_ref)
        current_cases = set(self.store.get_unc_cluster_case_ids(parent["id"]))
        to_move = [iid for iid in split_investigation_ids if iid in current_cases]
        if not to_move:
            raise ValueError(f"None of the specified investigation_ids belong to {parent['cluster_code']}.")

        child = self.store.create_unc_cluster(
            cluster_code=new_cluster_code,
            summary=summary or f"Split from {parent['cluster_code']}: {rationale}",
            motivation=parent["motivation"],
            metadata={"split_from": parent["cluster_code"], "split_from_id": parent["id"]},
        )
        for iid in to_move:
            self.store.detach_case_from_unc_cluster(parent["id"], iid)
            self.store.attach_case_to_unc_cluster(child["id"], iid, rationale=rationale, attached_by=actor)

        tr = self.store.record_unc_transition(
            source_cluster_id=parent["id"],
            target_cluster_id=child["id"],
            transition_type="split",
            rationale=rationale,
            actor=actor,
            details={"moved_cases": to_move, "new_cluster_code": child["cluster_code"]},
        )
        return {
            "parent_cluster": parent["cluster_code"],
            "remaining_cases": self.store.get_unc_cluster_case_ids(parent["id"]),
            "child_cluster": child["cluster_code"],
            "moved_cases": to_move,
            "transition": tr,
        }

    def graduate_cluster(
        self,
        cluster_ref: str,
        *,
        graduated_name: str,
        rationale: str,
        actor: str = "analyst",
        min_cases: int = 2,
        force: bool = False,
    ) -> dict[str, Any]:
        """Graduate a mature UNC cluster to a formal APT/FIN designation with immutable SHA-256 rationale."""
        cl = self._resolve_cluster(cluster_ref)
        cases = self.store.get_unc_cluster_case_ids(cl["id"])
        if len(cases) < min_cases and not force:
            raise ValueError(
                f"GRADUATION GATE BLOCKED: {cl['cluster_code']} has {len(cases)} case(s); "
                f"minimum {min_cases} corroborated cases required to graduate to '{graduated_name}'."
            )
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9 _\-]{2,48}$", graduated_name.strip()):
            raise ValueError(f"Invalid graduated actor name '{graduated_name}'.")

        updated = self.store.update_unc_cluster_state(
            cl["id"],
            status="graduated",
            graduated_name=graduated_name.strip(),
            metadata_patch={"graduated_by": actor, "graduated_at": utcnow_iso(), "case_count_at_graduation": len(cases)},
        )
        tr = self.store.record_unc_transition(
            source_cluster_id=cl["id"],
            transition_type="graduate",
            rationale=rationale,
            actor=actor,
            details={"from_code": cl["cluster_code"], "graduated_name": graduated_name.strip(), "case_ids": cases},
        )
        return {"cluster": updated, "transition": tr}

    @staticmethod
    def diff_profile_snapshots(
        before: ClusterProfileSnapshot,
        after: ClusterProfileSnapshot,
        *,
        from_label: str | None = None,
        to_label: str | None = None,
    ) -> ClusterSemanticDiff:
        """Compute exact Git-style semantic deltas across two actor profile snapshots (CF-089)."""
        dims: list[tuple[str, str, set[str], set[str]]] = [
            ("dedicated_ips", "ip", before.dedicated_ips, after.dedicated_ips),
            ("domains", "domain", before.domains, after.domains),
            ("dedicated_asns", "asn", before.dedicated_asns, after.dedicated_asns),
            ("certificates", "cert", before.certificates, after.certificates),
            ("ja4_jarm", "ja4", before.ja4_jarm, after.ja4_jarm),
            ("custom_malware", "malware", before.custom_malware, after.custom_malware),
            ("file_hashes", "sha256", before.file_hashes, after.file_hashes),
            ("ttps", "ttp", before.ttps, after.ttps),
            ("cves", "cve", before.cves, after.cves),
            ("sectors", "sector", before.sectors, after.sectors),
        ]
        added: dict[str, list[dict[str, Any]]] = {}
        retired: dict[str, list[dict[str, Any]]] = {}
        any_diff = False

        for dim_name, pfx, b_set, a_set in dims:
            add_vals = sorted(a_set - b_set)
            ret_vals = sorted(b_set - a_set)
            if add_vals:
                any_diff = True
                added[dim_name] = [
                    {"value": v, "provenance": after.provenance_by_artifact.get(f"{pfx}:{v}", [])}
                    for v in add_vals
                ]
            if ret_vals:
                any_diff = True
                retired[dim_name] = [
                    {"value": v, "provenance": before.provenance_by_artifact.get(f"{pfx}:{v}", [])}
                    for v in ret_vals
                ]

        return ClusterSemanticDiff(
            cluster_code=after.cluster_code,
            from_label=from_label or f"{before.cluster_code} ({len(before.case_ids)} cases @ {before.captured_at[:19]})",
            to_label=to_label or f"{after.cluster_code} ({len(after.case_ids)} cases @ {after.captured_at[:19]})",
            added=added,
            retired=retired,
            has_changes=any_diff,
        )

    def diff_cluster_evolution(
        self,
        cluster_ref: str,
        *,
        baseline_case_ids: list[str] | None = None,
        current_case_ids: list[str] | None = None,
    ) -> ClusterSemanticDiff:
        """Diff a living UNC cluster across time (first half / baseline cases -> latest cases)."""
        cl = self._resolve_cluster(cluster_ref)
        all_cases = self.store.get_unc_cluster_case_ids(cl["id"])
        if baseline_case_ids is None:
            if len(all_cases) < 2:
                b_ids = all_cases
                c_ids = all_cases
            else:
                b_ids = all_cases[:-1]
                c_ids = all_cases[-1:]
        else:
            b_ids = list(baseline_case_ids)
            c_ids = list(current_case_ids) if current_case_ids is not None else all_cases

        before = self.capture_profile_snapshot(cl["id"], investigation_ids_override=b_ids)
        after = self.capture_profile_snapshot(cl["id"], investigation_ids_override=c_ids)
        return self.diff_profile_snapshots(
            before,
            after,
            from_label=f"{cl['cluster_code']} baseline ({len(b_ids)} case(s))",
            to_label=f"{cl['cluster_code']} latest ({len(c_ids)} case(s))",
        )
