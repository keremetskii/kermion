"""Organization Digital Twin (Org Context Profile) + CISA/CERT-CC SSVC Decision Engine.

Answers the CISO & SOC's #1 question: "Does this campaign / CVE / breach affect US right now?"
Matches Dual-Graph investigations against the organization's:
  - Primary & subsidiary domains (catching brand impersonation / typosquatting)
  - Owned ASNs & public IP prefixes
  - Verified tech stack / CPE / SBOM inventory
  - Critical third-party vendors & MSPs (early supply-chain breach warning!)
  - Industry sector, geographies & active Priority Intelligence Requirements (PIRs)
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from pathlib import Path
from typing import Any

from .aliases import AliasResolver
from .config_io import load_config_file
from .detections.coverage_gap import compute_3d_coverage_gaps, index_existing_detection_rules
from .models import EntityType, HygieneAction
from .storage import DualGraphStore


@dataclass
class OrgContextProfile:
    org_name: str
    industry: str
    countries: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    brand_keywords: list[str] = field(default_factory=list)
    owned_asns: list[str] = field(default_factory=list)
    tech_stack_cpes: list[str] = field(default_factory=list)
    critical_vendors: list[str] = field(default_factory=list)
    crown_jewels: list[str] = field(default_factory=list)
    available_telemetry: list[str] = field(default_factory=list)
    pirs: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "OrgContextProfile":
        inds = raw.get("industry_verticals") or []
        industry = str(raw.get("industry") or (", ".join(str(x) for x in inds) if inds else "General"))
        countries = list(raw.get("countries") or raw.get("geographies") or [])
        asns = list(raw.get("owned_asns") or raw.get("asns") or [])
        cpes = list(raw.get("tech_stack_cpes") or raw.get("software_stack_cpes") or [])
        return cls(
            org_name=str(raw.get("org_name") or "My Organization"),
            industry=industry,
            countries=[str(c) for c in countries],
            domains=[str(d).lower() for d in (raw.get("domains") or [])],
            brand_keywords=[str(k).lower() for k in (raw.get("brand_keywords") or [])],
            owned_asns=[str(a).upper() for a in asns],
            tech_stack_cpes=[str(c).lower() for c in cpes],
            critical_vendors=[str(v).lower() for v in (raw.get("critical_vendors") or [])],
            crown_jewels=[str(j) for j in (raw.get("crown_jewels") or [])],
            available_telemetry=[str(t).lower() for t in (raw.get("available_telemetry") or [])],
            pirs=[str(p) for p in (raw.get("pirs") or [])],
        )

    @classmethod
    def load_file(cls, path: str | Path) -> "OrgContextProfile":
        return cls.from_dict(load_config_file(path))


@dataclass
class SSVCDecision:
    cve: str
    action: str          # Act | Attend | Track* | Track
    exploitation: str    # active | poc | none
    automatable: bool
    technical_impact: str  # total | partial
    mission_prevalence: str  # essential | support | minimal
    rationale: str


def evaluate_ssvc(
    cve: str,
    in_cisa_kev: bool = False,
    epss_score: float = 0.0,
    has_public_poc: bool = False,
    automatable: bool = False,
    technical_impact: str | None = None,   # total | partial (defaults to total if cvss >= 9.0 when omitted)
    mission_prevalence: str = "support",   # essential | support | minimal
    cvss: float | None = None,
) -> SSVCDecision:
    """Deterministic CISA/CERT-CC SSVC prioritization tree (aligned with BOD 26-04)."""
    eff_impact = technical_impact if technical_impact is not None else ("total" if (cvss is not None and cvss >= 9.0) else "partial")
    if in_cisa_kev or epss_score >= 0.70:
        exploitation = "active"
    elif has_public_poc or epss_score >= 0.20:
        exploitation = "poc"
    else:
        exploitation = "none"

    if exploitation == "active":
        if eff_impact == "total" or mission_prevalence == "essential" or automatable:
            action = "Act"
        else:
            action = "Attend"
    elif exploitation == "poc":
        if eff_impact == "total" and (automatable or mission_prevalence == "essential"):
            action = "Attend"
        elif automatable or mission_prevalence == "essential":
            action = "Track*"
        else:
            action = "Track"
    else:
        action = "Track*" if (eff_impact == "total" and mission_prevalence == "essential") else "Track"

    cvss_bit = f", CVSS={cvss:.1f}" if cvss is not None else ""
    return SSVCDecision(
        cve=cve.upper(),
        action=action,
        exploitation=exploitation,
        automatable=automatable,
        technical_impact=eff_impact,
        mission_prevalence=mission_prevalence,
        rationale=(
            f"SSVC={action}: exploitation={exploitation} (KEV={in_cisa_kev}, EPSS={epss_score:.2f}, PoC={has_public_poc}{cvss_bit}), "
            f"automatable={automatable}, impact={eff_impact}, mission={mission_prevalence}."
        ),
    )


@dataclass
class OrgExposureAssessment:
    org_name: str
    investigation_id: str
    relevance_verdict: str  # CRITICAL_DIRECT_HIT | HIGH_EXPOSURE | MODERATE_MONITOR | LOW_NOISE
    relevance_score: int    # 0..100
    direct_domain_or_brand_hits: list[str] = field(default_factory=list)
    tech_stack_hits: list[str] = field(default_factory=list)
    vendor_supply_chain_hits: list[str] = field(default_factory=list)
    owned_asn_hits: list[str] = field(default_factory=list)
    pir_matches: list[str] = field(default_factory=list)


def correlate_investigation_to_org(
    store: DualGraphStore,
    investigation_id: str,
    org: OrgContextProfile,
) -> OrgExposureAssessment:
    """Compute 'Does This Affect US Right Now?' against the Org Digital Twin."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = [e for e in store.get_investigation_entities(inv.id) if e.hygiene_status != HygieneAction.BLOCK]
    fact_nodes = store.get_exploration_nodes(inv.id)
    combined_corpus = (
        inv.title + " " + inv.objective + " " + " ".join(str(fn.content) for fn in fact_nodes)
    ).lower()

    brand_hits: list[str] = []
    tech_hits: list[str] = []
    vendor_hits: list[str] = []
    asn_hits: list[str] = []
    pir_hits: list[str] = []

    for ent in entities:
        val_low = ent.canonical_value.lower()
        if ent.entity_type == EntityType.DOMAIN:
            for kw in org.brand_keywords:
                if kw in val_low and val_low not in org.domains:
                    brand_hits.append(f"Lookalike/impersonation domain '{ent.canonical_value}' matches brand '{kw}'")
            if val_low in org.domains:
                brand_hits.append(f"Exact owned domain '{ent.canonical_value}' observed in threat graph")
        elif ent.entity_type == EntityType.ASN and ent.canonical_value.upper() in org.owned_asns:
            asn_hits.append(ent.canonical_value.upper())
        elif ent.entity_type == EntityType.CPE:
            for cpe in org.tech_stack_cpes:
                if cpe in val_low or val_low in cpe:
                    tech_hits.append(ent.canonical_value)

    for vendor in org.critical_vendors:
        if vendor in combined_corpus:
            vendor_hits.append(vendor)

    for cpe in org.tech_stack_cpes:
        parts = cpe.split(":")
        short_prod = parts[4] if len(parts) > 4 else cpe
        vendor_part = parts[3] if len(parts) > 3 else ""
        candidates = {short_prod, short_prod.replace("_", " "), short_prod.replace("-", " ")}
        if vendor_part and short_prod:
            candidates.add(f"{vendor_part} {short_prod.replace('_', ' ')}")
        if any(len(c) >= 4 and c in combined_corpus for c in candidates) and short_prod not in tech_hits:
            tech_hits.append(short_prod)

    for pir in org.pirs:
        pir_terms = [w for w in pir.lower().split() if len(w) >= 5]
        if sum(1 for t in pir_terms if t in combined_corpus) >= 2:
            pir_hits.append(pir)

    score = min(
        100,
        len(brand_hits) * 40 + len(asn_hits) * 45 + len(tech_hits) * 25 + len(vendor_hits) * 35 + len(pir_hits) * 15,
    )
    if score >= 70:
        verdict = "CRITICAL_DIRECT_HIT"
    elif score >= 40:
        verdict = "HIGH_EXPOSURE"
    elif score >= 15:
        verdict = "MODERATE_MONITOR"
    else:
        verdict = "LOW_NOISE"

    return OrgExposureAssessment(
        org_name=org.org_name,
        investigation_id=inv.id,
        relevance_verdict=verdict,
        relevance_score=score,
        direct_domain_or_brand_hits=brand_hits,
        tech_stack_hits=tech_hits,
        vendor_supply_chain_hits=vendor_hits,
        owned_asn_hits=asn_hits,
        pir_matches=pir_hits,
    )


_RFI_STOPWORDS = frozenset(
    {"does", "this", "that", "with", "from", "have", "about", "what", "which", "affect", "right", "there", "their", "been", "exposed", "impact", "new", "our", "are", "for"}
)
_CVE_RFI_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)


@dataclass
class RFITriageResult:
    rfi_question: str
    org_name: str
    exposure_verdict: str  # EXPOSED | PARTIAL | NOT_EXPOSED | UNKNOWN
    exposure_score: int
    ssvc_urgency: str      # Act | Attend | Track* | Track | N/A
    structured_pirs: list[str]
    matched_investigations: list[dict[str, str]]
    vendor_alias_resolutions: list[dict[str, Any]]
    matched_cves_ssvc: list[dict[str, Any]]
    direct_hits: dict[str, list[str]]
    detection_blind_spots: list[dict[str, Any]]
    executive_recommendation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rfi_question": self.rfi_question,
            "org_name": self.org_name,
            "exposure_verdict": self.exposure_verdict,
            "exposure_score": self.exposure_score,
            "ssvc_urgency": self.ssvc_urgency,
            "structured_pirs": self.structured_pirs,
            "matched_investigations": self.matched_investigations,
            "vendor_alias_resolutions": self.vendor_alias_resolutions,
            "matched_cves_ssvc": self.matched_cves_ssvc,
            "direct_hits": self.direct_hits,
            "detection_blind_spots": self.detection_blind_spots,
            "executive_recommendation": self.executive_recommendation,
        }


def triage_rfi_against_org(
    store: DualGraphStore,
    question: str,
    org: OrgContextProfile,
    *,
    investigation_id: str | None = None,
    existing_rules_dir: str | Path | None = None,
) -> RFITriageResult:
    """Sidecar RFI Intake & Org Digital Twin Exposure Engine (CF-090).

    Converts ad-hoc Slack/executive RFIs into structured PIRs, deterministic Exposure Verdicts
    (`EXPOSED | PARTIAL | NOT_EXPOSED | UNKNOWN`), SSVC urgency, and 3D DeTT&CT blind spots.
    """
    q_clean = str(question or "").strip()
    raw_tokens = [
        t.lower()
        for t in re.findall(r"[A-Za-z0-9._:-]{3,}", q_clean)
        if t.lower() not in _RFI_STOPWORDS
    ]
    cves_in_q = sorted({m.upper() for m in _CVE_RFI_RE.findall(q_clean)})

    # Expand actor aliases via Vendor-Babel so asking about "Octo Tempest" matches "UNC3944" / "Scattered Spider"
    resolver = AliasResolver()
    expanded_tokens: set[str] = set(raw_tokens)
    alias_resolutions: list[dict[str, Any]] = []
    seen_canon: set[str] = set()
    # Check 1-gram and 2-gram phrases against Vendor-Babel
    words = re.findall(r"[A-Za-z0-9_-]+", q_clean)
    cand_phrases = list(words) + [f"{words[i]} {words[i + 1]}" for i in range(len(words) - 1)]
    for phr in cand_phrases:
        if len(phr) < 4:
            continue
        cl = resolver.resolve(phr)
        if cl is not None and cl.canonical_name not in seen_canon:
            seen_canon.add(cl.canonical_name)
            alias_resolutions.append(resolver.translate_vendor_babel(phr))
            expanded_tokens.add(cl.canonical_name.lower())
            for al in cl.aliases:
                expanded_tokens.add(al.lower())

    matched_inv_ids: list[str] = []
    if investigation_id:
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation '{investigation_id}' not found.")
        matched_inv_ids = [inv.id]
    else:
        inv_id_set: set[str] = set()
        ent_rows = store.conn.execute(
            "SELECT id, canonical_value FROM entities WHERE hygiene_status != 'block'"
        ).fetchall()
        for r in ent_rows:
            val_low = str(r["canonical_value"]).lower()
            if any(tok in val_low or val_low in tok for tok in expanded_tokens if len(tok) >= 4):
                for ar in store.conn.execute(
                    "SELECT DISTINCT investigation_id FROM investigation_anchors WHERE entity_id = ?",
                    (r["id"],),
                ).fetchall():
                    inv_id_set.add(str(ar["investigation_id"]))
        for ir in store.conn.execute("SELECT id, title, objective FROM investigations").fetchall():
            blob = f"{ir['title']} {ir['objective']}".lower()
            if any(c.lower() in blob for c in cves_in_q) or any(cn.lower() in blob for cn in seen_canon):
                inv_id_set.add(str(ir["id"]))
            elif sum(1 for tok in raw_tokens if tok in blob) >= 2:
                inv_id_set.add(str(ir["id"]))
        matched_inv_ids = sorted(inv_id_set)

    # Derive structured PIRs cleanly from the executive RFI
    structured_pirs = [
        f"Confirm whether assets in {org.org_name}'s inventory ({len(org.tech_stack_cpes)} CPEs, {len(org.domains)} domains, {len(org.owned_asns)} ASNs) match indicators from: {q_clean}",
        "Verify whether active exploitation (CISA KEV / EPSS >= 0.70) or lookalike brand targeting is corroborated by immutable receipts.",
        "Identify DeTT&CT visibility or STP detection blind spots for all observed ATT&CK techniques before issuing executive clearance.",
    ]

    if not matched_inv_ids:
        return RFITriageResult(
            rfi_question=q_clean,
            org_name=org.org_name,
            exposure_verdict="UNKNOWN",
            exposure_score=0,
            ssvc_urgency="N/A",
            structured_pirs=structured_pirs,
            matched_investigations=[],
            vendor_alias_resolutions=alias_resolutions,
            matched_cves_ssvc=[],
            direct_hits={"domains_or_brands": [], "tech_stack_cpes": [], "critical_vendors": [], "owned_asns": [], "pirs": []},
            detection_blind_spots=[],
            executive_recommendation=(
                "UNKNOWN: No corroborated Dual-Graph telemetry matches this RFI yet. "
                "Open an investigation (`open_investigation`) and collect SIEM/EDR/TI receipts before advising leadership."
            ),
        )

    matched_invs_meta: list[dict[str, str]] = []
    agg_brand: list[str] = []
    agg_tech: list[str] = []
    agg_vendor: list[str] = []
    agg_asn: list[str] = []
    agg_pir: list[str] = []
    best_score = 0
    ssvc_rows: list[dict[str, Any]] = []
    seen_cves: set[str] = set()
    blind_spots: list[dict[str, Any]] = []
    seen_blind_ttps: set[str] = set()
    existing_rules = index_existing_detection_rules(existing_rules_dir) if existing_rules_dir else []
    avail_tel = set(org.available_telemetry) or None

    for iid in matched_inv_ids:
        inv = store.get_investigation(iid)
        if not inv:
            continue
        matched_invs_meta.append({"investigation_id": inv.id, "title": inv.title, "tlp": inv.tlp_level.value})
        exp = correlate_investigation_to_org(store, inv.id, org)
        best_score = max(best_score, exp.relevance_score)
        agg_brand.extend(x for x in exp.direct_domain_or_brand_hits if x not in agg_brand)
        agg_tech.extend(x for x in exp.tech_stack_hits if x not in agg_tech)
        agg_vendor.extend(x for x in exp.vendor_supply_chain_hits if x not in agg_vendor)
        agg_asn.extend(x for x in exp.owned_asn_hits if x not in agg_asn)
        agg_pir.extend(x for x in exp.pir_matches if x not in agg_pir)

        # Evaluate SSVC across observed CVEs
        for ent in store.get_investigation_entities(inv.id):
            if ent.entity_type == EntityType.CVE and ent.canonical_value not in seen_cves:
                seen_cves.add(ent.canonical_value)
                attrs = ent.attributes or {}
                in_kev = bool(attrs.get("in_cisa_kev") or attrs.get("kev") or attrs.get("cisa_kev"))
                epss = float(attrs.get("epss") or attrs.get("epss_score") or 0.0)
                cvss_v = float(attrs["cvss"]) if attrs.get("cvss") is not None else None
                has_poc = bool(attrs.get("has_public_poc") or attrs.get("exploit_available"))
                mission = "essential" if (agg_tech or agg_vendor or org.crown_jewels) else "support"
                ssvc = evaluate_ssvc(
                    ent.canonical_value,
                    in_cisa_kev=in_kev,
                    epss_score=epss,
                    has_public_poc=has_poc,
                    automatable=bool(attrs.get("automatable", in_kev)),
                    mission_prevalence=mission,
                    cvss=cvss_v,
                )
                ssvc_rows.append(
                    {
                        "cve": ssvc.cve,
                        "action": ssvc.action,
                        "exploitation": ssvc.exploitation,
                        "rationale": ssvc.rationale,
                    }
                )

        # 3D DeTT&CT Detection Blind Spots for observed TTPs
        cov = compute_3d_coverage_gaps(store, inv.id, existing_rules=existing_rules, available_telemetry=avail_tel)
        for row in cov.rows:
            if row.robustness_verdict != "RESILIENT" and row.technique_id not in seen_blind_ttps:
                seen_blind_ttps.add(row.technique_id)
                blind_spots.append(
                    {
                        "technique_id": row.technique_id,
                        "technique_name": row.technique_name,
                        "verdict": row.robustness_verdict,
                        "missing_telemetry": row.visibility_gap,
                        "d3fend": row.d3fend_countermeasures,
                    }
                )

    ssvc_rank = {"Act": 4, "Attend": 3, "Track*": 2, "Track": 1}
    top_ssvc = max((r["action"] for r in ssvc_rows), key=lambda a: ssvc_rank.get(a, 0), default="N/A")

    has_inventory = bool(org.tech_stack_cpes or org.domains or org.owned_asns or org.critical_vendors)
    direct_exposure = bool(agg_tech or agg_asn or agg_vendor or any("Exact owned domain" in b for b in agg_brand))
    partial_exposure = bool(agg_brand or agg_pir)

    if direct_exposure:
        verdict = "EXPOSED"
        rec = (
            f"EXPOSED ({best_score}/100, SSVC={top_ssvc}): Direct overlap with {org.org_name}'s inventory/vendors. "
            f"Initiate immediate patching/containment and close {len(blind_spots)} DeTT&CT detection blind spot(s)."
        )
    elif partial_exposure:
        verdict = "PARTIAL"
        rec = (
            f"PARTIAL ({best_score}/100, SSVC={top_ssvc}): Brand lookalike or PIR/sector alignment detected without direct CPE/ASN match. "
            "Run targeted hunt cards and verify perimeter asset inventory."
        )
    elif has_inventory:
        verdict = "NOT_EXPOSED"
        rec = (
            f"NOT_EXPOSED (0/100): Corroborated threat telemetry does not match {org.org_name}'s registered CPEs, "
            "ASNs, domains, or critical vendors. Continue passive monitoring."
        )
    else:
        verdict = "UNKNOWN"
        rec = (
            f"UNKNOWN: {org.org_name}'s Org Digital Twin has no populated CPEs, ASNs, domains, or critical vendors. "
            "Populate `.kermion/org_profile.json` before issuing a NOT_EXPOSED clearance."
        )

    return RFITriageResult(
        rfi_question=q_clean,
        org_name=org.org_name,
        exposure_verdict=verdict,
        exposure_score=best_score,
        ssvc_urgency=top_ssvc,
        structured_pirs=structured_pirs,
        matched_investigations=matched_invs_meta,
        vendor_alias_resolutions=alias_resolutions,
        matched_cves_ssvc=ssvc_rows,
        direct_hits={
            "domains_or_brands": agg_brand,
            "tech_stack_cpes": agg_tech,
            "critical_vendors": agg_vendor,
            "owned_asns": agg_asn,
            "pirs": agg_pir,
        },
        detection_blind_spots=blind_spots,
        executive_recommendation=rec,
    )
