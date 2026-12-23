"""Extended Structured Analytic Techniques (SATs): KAC, Premortem & I&W Tripwire Matrix (CF-037).

Implements Richards Heuer & Randolph Pherson's anti-bias analytic checks deterministically
over a Kermion Dual-Graph investigation:
  1. Key Assumptions Check (KAC) — surfaces implicit fragile premises & generates verification tasks.
  2. Premortem Analysis — prospective hindsight enumerating how the current conclusion could fail.
  3. Indicators & Warnings (I&W) Matrix — converts hypotheses into observable tripwires
     with deterministic state transitions (`Baseline -> Watch -> Warning -> Triggered`).
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import EntityType, HygieneAction
from .storage import DualGraphStore


@dataclass
class KeyAssumption:
    assumption: str
    stability: str  # Solid | Fragile | Unsupported
    impact_if_wrong: str
    verification_task: str


@dataclass
class PremortemScenario:
    failure_mode: str
    causal_path: str
    preventive_check: str


@dataclass
class IWTripwire:
    indicator_name: str
    threshold_description: str
    current_state: str  # Baseline | Watch | Warning | Triggered
    matched_evidence: list[str] = field(default_factory=list)


@dataclass
class SATsBundle:
    investigation_id: str
    key_assumptions: list[KeyAssumption]
    premortem_scenarios: list[PremortemScenario]
    iw_matrix: list[IWTripwire]


def run_extended_sats(store: DualGraphStore, investigation_id: str) -> SATsBundle:
    """Deterministically generate KAC, Premortem, and I&W Tripwire state from Dual-Graph facts."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = store.get_investigation_entities(inv.id)
    receipts = store.get_investigation_receipts(inv.id)
    overlaps = store.find_silent_overlaps(inv.id)

    clean_ips = [e for e in entities if e.entity_type == EntityType.IP and e.hygiene_status == HygieneAction.ALLOW]
    cdn_ips = [e for e in entities if e.entity_type == EntityType.IP and e.hygiene_status == HygieneAction.REROUTE]
    ttps = [e for e in entities if e.entity_type == EntityType.ATTACK_PATTERN]
    cves = [e for e in entities if e.entity_type == EntityType.CVE]
    exfil = [e for e in entities if e.entity_type in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK)]
    unique_roots = len({r.root_origin_id for r in receipts})

    # 1. Key Assumptions Check (KAC)
    assumptions: list[KeyAssumption] = []
    if clean_ips:
        assumptions.append(
            KeyAssumption(
                assumption=f"Observed origin IP(s) ({clean_ips[0].canonical_value}) are dedicated to one operator rather than shared/bulletproof multi-tenant VPS.",
                stability="Fragile" if unique_roots < 2 else "Solid",
                impact_if_wrong="Co-hosted unrelated campaigns could be falsely merged into one intrusion set.",
                verification_task="Check passive DNS density, open-port banner uniqueness, and TLS cert serials on the IP.",
            )
        )
    if unique_roots <= 1:
        assumptions.append(
            KeyAssumption(
                assumption="Single independent source collection accurately reflects adversary infrastructure without spoofing or sinkholing.",
                stability="Unsupported",
                impact_if_wrong="Single-source bias or circular reporting may invalidate attribution confidence.",
                verification_task="Corroborate with >=1 independent passive source (e.g., crt.sh + RDAP + InternetDB).",
            )
        )
    if exfil:
        assumptions.append(
            KeyAssumption(
                assumption="Extracted Telegram/Discord exfiltration endpoint belongs to a single operator rather than a shared MaaS log-cloud broker.",
                stability="Fragile",
                impact_if_wrong="Could misattribute a commodity MaaS buyer as a unified APT group.",
                verification_task="Cross-check build IDs, target geo filters, and infrastructure timing across Silent Overlaps.",
            )
        )

    # 2. Premortem Analysis ("Assume 90 days from now our conclusion proved wrong...")
    premortems = [
        PremortemScenario(
            failure_mode="False-Flag / Commodity Tool Reuse Misattribution",
            causal_path="Adversary rented identical bulletproof VPS/MaaS stealer builder as an unrelated actor.",
            preventive_check="Require >=2 independent Pyramid-of-Pain Level 4-6 overlaps (TTP + config + custom cert) before naming an intrusion set.",
        ),
        PremortemScenario(
            failure_mode="Missed Parallel Staging Infrastructure",
            causal_path="Operator rotated away from blocked domains to dormant lookalike domains behind CDN.",
            preventive_check="Activate Watchtower IOFA mode on distilled ASN/prefix/domain-stem DNA immediately.",
        ),
    ]
    if any(r.prompt_injection_hit for r in receipts):
        premortems.append(
            PremortemScenario(
                failure_mode="Adversary Counter-Intelligence Poisoning",
                causal_path="Scraped threat artifact contained deliberate indirect prompt-injection payloads trying to steer analysis.",
                preventive_check="Audit quarantined receipt payloads manually and keep automated enrichment strictly read-only.",
            )
        )

    # 3. Indicators & Warnings (I&W) Tripwire Matrix
    iw_matrix = [
        IWTripwire(
            indicator_name="Origin Infrastructure Exposure / Active C2",
            threshold_description="Clean non-CDN origin IP or C2 server resolved with open service ports.",
            current_state="Triggered" if clean_ips else ("Watch" if cdn_ips else "Baseline"),
            matched_evidence=[e.canonical_value for e in clean_ips[:5]],
        ),
        IWTripwire(
            indicator_name="Active Credential Exfiltration Channel",
            threshold_description="Confirmed Telegram Bot API / Discord Webhook exfiltration artifact.",
            current_state="Triggered" if exfil else "Baseline",
            matched_evidence=[e.entity_type.value for e in exfil[:5]],
        ),
        IWTripwire(
            indicator_name="Cross-Campaign Resurgence (Silent Overlap)",
            threshold_description="Rare high-quality artifact reappears across distinct investigations.",
            current_state="Warning" if overlaps else "Baseline",
            matched_evidence=[o.entity.canonical_value for o in overlaps[:5]],
        ),
        IWTripwire(
            indicator_name="Vulnerability Weaponization Signal",
            threshold_description="CVE tied directly to adversary infrastructure or observed TTPs.",
            current_state="Warning" if cves else ("Watch" if ttps else "Baseline"),
            matched_evidence=[c.canonical_value for c in cves[:5]],
        ),
    ]

    return SATsBundle(
        investigation_id=inv.id,
        key_assumptions=assumptions,
        premortem_scenarios=premortems,
        iw_matrix=iw_matrix,
    )
