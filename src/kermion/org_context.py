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
from pathlib import Path
from typing import Any

from .config_io import load_config_file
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
    pirs: list[str] = field(default_factory=list)

    @classmethod
    def load_file(cls, path: str | Path) -> "OrgContextProfile":
        raw = load_config_file(path)
        return cls(
            org_name=str(raw["org_name"]),
            industry=str(raw.get("industry", "General")),
            countries=list(raw.get("countries") or []),
            domains=[d.lower() for d in (raw.get("domains") or [])],
            brand_keywords=[k.lower() for k in (raw.get("brand_keywords") or [])],
            owned_asns=[a.upper() for a in (raw.get("owned_asns") or [])],
            tech_stack_cpes=[c.lower() for c in (raw.get("tech_stack_cpes") or [])],
            critical_vendors=[v.lower() for v in (raw.get("critical_vendors") or [])],
            pirs=list(raw.get("pirs") or []),
        )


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
        short_prod = cpe.split(":")[4] if cpe.count(":") >= 4 else cpe
        if len(short_prod) >= 4 and short_prod in combined_corpus and short_prod not in tech_hits:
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
