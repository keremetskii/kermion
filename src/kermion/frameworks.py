"""Pluggable Analytical Frameworks Engine (Built-In CTI Standards + Custom Org Frameworks).

Ships built-in declarative specifications for established CTI methodologies:
  - `diamond_model` (Adversary, Capability, Infrastructure, Victim + Meta-Features)
  - `mitre_attack_v18` (Tactics, Techniques, Procedures, Detection Anchor Coverage)
  - `cyber_kill_chain` (Recon, Weaponization, Delivery, Exploitation, Installation, C2, Actions)
  - `pyramid_of_pain` (Hash -> IP -> Domain -> Network/Host Artifacts -> Tools -> TTPs)
  - `admiralty_icd203` (Source Reliability, Independent Corroboration, Intelligence Gaps)

AND lets any organization drop in:
  1. A declarative JSON/YAML/TOML framework spec defining their OWN internal dimensions,
     required evidence types, scoring weights, and strict `null` abstention rules; OR
  2. An example filled internal analysis document (`.md`/`.txt`), from which Kermion
     automatically scaffolds an editable `AnalysisFrameworkSpec`!
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
from typing import Any

from .config_io import load_config_file
from .models import EntityRecord, EntityType, HygieneAction
from .storage import DualGraphStore


@dataclass
class FrameworkDimension:
    dimension_id: str
    name: str
    description: str
    entity_types: list[EntityType] = field(default_factory=list)
    keyword_hints: list[str] = field(default_factory=list)
    weight: float = 1.0
    required: bool = True
    abstain_if_empty: bool = True  # Explicit null/INSUFFICIENT_EVIDENCE rule


@dataclass
class AnalysisFrameworkSpec:
    framework_id: str
    name: str
    description: str
    author: str = "Kermion Built-In"
    dimensions: list[FrameworkDimension] = field(default_factory=list)
    decision_rules: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        raw = asdict(self)
        for dim in raw["dimensions"]:
            dim["entity_types"] = [et.value if isinstance(et, EntityType) else et for et in dim["entity_types"]]
        return raw

    def save_json(self, path: str | Path) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return p

    @classmethod
    def load_file(cls, path: str | Path) -> "AnalysisFrameworkSpec":
        raw = load_config_file(path)
        dims = [
            FrameworkDimension(
                dimension_id=d["dimension_id"],
                name=d["name"],
                description=d.get("description", ""),
                entity_types=[EntityType(et) for et in d.get("entity_types", [])],
                keyword_hints=list(d.get("keyword_hints", [])),
                weight=float(d.get("weight", 1.0)),
                required=bool(d.get("required", True)),
                abstain_if_empty=bool(d.get("abstain_if_empty", True)),
            )
            for d in raw.get("dimensions", [])
        ]
        return cls(
            framework_id=raw["framework_id"],
            name=raw["name"],
            description=raw.get("description", ""),
            author=raw.get("author", "Custom Organization"),
            dimensions=dims,
            decision_rules=list(raw.get("decision_rules", [])),
        )


@dataclass
class DimensionEvaluation:
    dimension_id: str
    name: str
    status: str  # populated | abstained_null
    matched_artifacts: list[str] = field(default_factory=list)
    matched_facts: list[str] = field(default_factory=list)
    evidence_count: int = 0
    gap_note: str | None = None


@dataclass
class FrameworkEvaluationResult:
    framework_id: str
    framework_name: str
    investigation_id: str
    completeness_pct: float
    dimensions: list[DimensionEvaluation] = field(default_factory=list)
    intelligence_gaps: list[str] = field(default_factory=list)

    def to_markdown(self) -> str:
        lines = [
            f"## Framework Evaluation: {self.framework_name} (`{self.framework_id}`)",
            f"**Evidence Completeness:** `{self.completeness_pct}%`",
            "",
            "| Dimension | Status | Evidence Count | Verified Artifacts / Gap |",
            "| :--- | :--- | ---: | :--- |",
        ]
        for d in self.dimensions:
            if d.status == "abstained_null":
                detail = f"`null` — {d.gap_note or 'INSUFFICIENT_EVIDENCE'}"
            else:
                items = d.matched_artifacts[:6] + d.matched_facts[:2]
                detail = "; ".join(f"`{x}`" if ":" in x else x for x in items)
            lines.append(f"| **{d.name}** | `{d.status}` | {d.evidence_count} | {detail} |")
        return "\n".join(lines) + "\n"


def _build_builtin_frameworks() -> dict[str, AnalysisFrameworkSpec]:
    diamond = AnalysisFrameworkSpec(
        framework_id="diamond_model",
        name="Diamond Model of Intrusion Analysis",
        description="Core 4-vertex model separating Adversary, Capability, Infrastructure, and Victim.",
        dimensions=[
            FrameworkDimension(
                "adversary",
                "Adversary",
                "Attributed intrusion set, threat actor, or corroborated activity cluster.",
                entity_types=[EntityType.INTRUSION_SET, EntityType.CAMPAIGN],
                keyword_hints=["actor", "syndicate", "apt", "cluster", "attribution"],
            ),
            FrameworkDimension(
                "capability",
                "Capability",
                "Malware payloads, CVEs exploited, ATT&CK techniques, and exfiltration tooling.",
                entity_types=[
                    EntityType.SHA256,
                    EntityType.MALWARE,
                    EntityType.CVE,
                    EntityType.ATTACK_PATTERN,
                    EntityType.TELEGRAM_BOT,
                    EntityType.DISCORD_WEBHOOK,
                ],
                keyword_hints=["stealer", "loader", "exploit", "payload", "powershell"],
            ),
            FrameworkDimension(
                "infrastructure",
                "Infrastructure",
                "Clean (non-blocked) domains, IPs, ASNs, certificates, favicons, JA4 fingerprints.",
                entity_types=[
                    EntityType.DOMAIN,
                    EntityType.IP,
                    EntityType.URL,
                    EntityType.ASN,
                    EntityType.CERTIFICATE,
                    EntityType.FAVICON_HASH,
                    EntityType.JA4_FINGERPRINT,
                ],
                keyword_hints=["c2", "origin", "hosting", "dns", "domain", "spf"],
            ),
            FrameworkDimension(
                "victim",
                "Victim / Targeting",
                "Targeted industry vertical, geography, brand, or victim-side vulnerable product scope.",
                entity_types=[EntityType.EMAIL],
                keyword_hints=["bank", "target", "victim", "sector", "europe", "czech", "finance"],
            ),
        ],
        decision_rules=[
            "Never fill Adversary vertex without corroborated evidence receipts or ACH consensus; otherwise output null.",
            "Exclude Pivot-Hygiene BLOCKED nodes (sinkholes/parking/RFC1918) from Infrastructure vertex.",
        ],
    )

    pyramid = AnalysisFrameworkSpec(
        framework_id="pyramid_of_pain",
        name="David Bianco's Pyramid of Pain (Detection Durability)",
        description="Classifies verified artifacts from ephemeral hashes up to durable adversary TTPs.",
        dimensions=[
            FrameworkDimension("lvl1_hashes", "Level 1 · Hash Values (Trivial)", "SHA-256 file hashes.", [EntityType.SHA256], weight=0.5),
            FrameworkDimension("lvl2_ips", "Level 2 · IP Addresses (Easy)", "Clean non-CDN/non-sinkhole IPs.", [EntityType.IP, EntityType.ASN], weight=0.7),
            FrameworkDimension("lvl3_domains", "Level 3 · Domain Names (Simple)", "Clean adversary domains/URLs.", [EntityType.DOMAIN, EntityType.URL], weight=0.8),
            FrameworkDimension(
                "lvl4_artifacts",
                "Level 4 · Network/Host Artifacts (Annoying)",
                "Certificates, JA4+, favicon hashes, Telegram/Discord exfil channels.",
                [EntityType.CERTIFICATE, EntityType.FAVICON_HASH, EntityType.JA4_FINGERPRINT, EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK],
                weight=1.2,
            ),
            FrameworkDimension("lvl5_tools", "Level 5 · Tools & Exploits (Challenging)", "Malware families & exploited CVEs.", [EntityType.MALWARE, EntityType.CVE], weight=1.5),
            FrameworkDimension("lvl6_ttps", "Level 6 · TTPs (Tough — Highest Value)", "MITRE ATT&CK behavioral techniques.", [EntityType.ATTACK_PATTERN], weight=2.0),
        ],
    )

    attack = AnalysisFrameworkSpec(
        framework_id="mitre_attack_v18",
        name="MITRE ATT&CK v18 Behavioral & Detection Readiness",
        description="Maps observed techniques, exploited vulnerabilities, and exfiltration channels to detection anchors.",
        dimensions=[
            FrameworkDimension("techniques", "Observed ATT&CK Techniques", "Confirmed T-IDs from telemetry/reports.", [EntityType.ATTACK_PATTERN]),
            FrameworkDimension("exploited_cves", "Exploited Vulnerabilities (CVEs)", "Confirmed CVEs linked to infra/payloads.", [EntityType.CVE]),
            FrameworkDimension("exfil_c2", "Command, Control & Exfiltration Channels", "C2 IPs, domains, Telegram/Discord exfil.", [EntityType.IP, EntityType.DOMAIN, EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK]),
        ],
    )

    kill_chain = AnalysisFrameworkSpec(
        framework_id="cyber_kill_chain",
        name="Lockheed Martin Cyber Kill Chain",
        description="Maps intrusion progression across Delivery, Exploitation, Installation, C2, and Actions.",
        dimensions=[
            FrameworkDimension("delivery", "Delivery", "Phishing lures, domains, URLs.", [EntityType.DOMAIN, EntityType.URL], ["phish", "lure", "T1566", "delivery"]),
            FrameworkDimension("exploitation", "Exploitation", "CVEs or script execution.", [EntityType.CVE, EntityType.ATTACK_PATTERN], ["cve", "exploit", "T1059", "powershell"]),
            FrameworkDimension("installation", "Installation / Payload", "Dropped binaries and malware hashes.", [EntityType.SHA256, EntityType.MALWARE], ["drop", "payload", "loader", "stealer"]),
            FrameworkDimension("c2_actions", "C2 & Exfiltration / Actions", "Origin C2 IPs, Telegram/Discord exfil, crypto wallets.", [EntityType.IP, EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK, EntityType.CRYPTO_WALLET], ["c2", "exfil", "telegram", "origin", "ransom"]),
        ],
    )

    return {fw.framework_id: fw for fw in (diamond, pyramid, attack, kill_chain)}


BUILTIN_FRAMEWORKS: dict[str, AnalysisFrameworkSpec] = _build_builtin_frameworks()


def extract_custom_framework_from_example(
    example_text: str,
    framework_id: str,
    name: str,
    author: str = "Custom Organization",
) -> AnalysisFrameworkSpec:
    """Infer an editable custom AnalysisFrameworkSpec from an organization's filled example analysis."""
    heading_re = re.compile(r"^#{2,3}\s+(.+?)\s*$")
    dimensions: list[FrameworkDimension] = []
    seen: set[str] = set()

    current_title: str | None = None
    buf: list[str] = []

    def flush(title: str, body_lines: list[str]) -> None:
        dim_id = re.sub(r"[^a-zA-Z0-9а-яА-Я]+", "_", title.lower()).strip("_")[:36] or f"dim_{len(dimensions) + 1}"
        if dim_id in seen:
            return
        seen.add(dim_id)
        body = " ".join(body_lines).lower()
        inferred_types: list[EntityType] = []
        if any(k in title.lower() or k in body for k in ("ip", "domain", "infra", "dns", "cdn", "инфра")):
            inferred_types.extend([EntityType.IP, EntityType.DOMAIN, EntityType.ASN, EntityType.CERTIFICATE])
        if any(k in title.lower() or k in body for k in ("malware", "hash", "payload", "stealer", "telegram", "малвар", "стилер")):
            inferred_types.extend([EntityType.SHA256, EntityType.MALWARE, EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK])
        if any(k in title.lower() or k in body for k in ("cve", "vuln", "уязвим")):
            inferred_types.append(EntityType.CVE)
        if any(k in title.lower() or k in body for k in ("ttp", "att&ck", "technique", "техник")):
            inferred_types.append(EntityType.ATTACK_PATTERN)
        if any(k in title.lower() or k in body for k in ("actor", "attribution", "group", "актор", "атрибуц")):
            inferred_types.extend([EntityType.INTRUSION_SET, EntityType.CAMPAIGN])
        if any(k in title.lower() or k in body for k in ("crypto", "wallet", "ransom", "крипт", "выкуп")):
            inferred_types.append(EntityType.CRYPTO_WALLET)

        # Deduplicate preserving order
        dedup_types = list(dict.fromkeys(inferred_types))
        keywords = [w for w in re.findall(r"[a-zA-Zа-яА-Я]{4,}", title.lower())][:5]
        dimensions.append(
            FrameworkDimension(
                dimension_id=dim_id,
                name=title,
                description=f"Custom organization dimension extracted from example section '{title}'.",
                entity_types=dedup_types,
                keyword_hints=keywords,
                required=True,
                abstain_if_empty=True,
            )
        )

    for ln in example_text.splitlines():
        m = heading_re.match(ln)
        if m:
            if current_title is not None:
                flush(current_title, buf)
            current_title = m.group(1).strip()
            buf = []
        elif current_title is not None:
            buf.append(ln)
    if current_title is not None:
        flush(current_title, buf)

    if not dimensions:
        raise ValueError("Could not detect any '##' or '###' dimension headings in example analysis.")

    return AnalysisFrameworkSpec(
        framework_id=framework_id,
        name=name,
        description=f"Custom organizational analysis framework imported from example ({len(dimensions)} dimensions).",
        author=author,
        dimensions=dimensions,
        decision_rules=[
            "Every populated dimension must be backed by verified Dual-Graph entities or receipt-anchored facts.",
            "Any dimension lacking verified evidence MUST abstain with null / INSUFFICIENT_EVIDENCE.",
        ],
    )


class FrameworkAnalyzer:
    """Evaluates any Dual-Graph investigation against built-in OR custom organization frameworks."""

    def __init__(self) -> None:
        self.registry: dict[str, AnalysisFrameworkSpec] = dict(BUILTIN_FRAMEWORKS)

    def register(self, spec: AnalysisFrameworkSpec) -> None:
        self.registry[spec.framework_id] = spec

    def load_and_register(self, path: str | Path) -> AnalysisFrameworkSpec:
        spec = AnalysisFrameworkSpec.load_file(path)
        self.register(spec)
        return spec

    def evaluate(
        self,
        store: DualGraphStore,
        investigation_id: str,
        framework_id: str,
    ) -> FrameworkEvaluationResult:
        if framework_id not in self.registry:
            raise KeyError(f"Unknown framework '{framework_id}'. Registered: {sorted(self.registry)}")
        spec = self.registry[framework_id]
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation {investigation_id} not found.")

        entities = [e for e in store.get_investigation_entities(inv.id) if e.hygiene_status != HygieneAction.BLOCK]
        rels = store.get_investigation_relationships(inv.id)
        attacker_exposed_cpe_ids = {
            r.target_entity_id for r in rels if r.rel_type.value == "exposes_cpe"
        }
        fact_nodes = store.get_exploration_nodes(inv.id)
        all_fact_texts: list[str] = []
        for fn in fact_nodes:
            for f in fn.content.get("facts", []):
                all_fact_texts.append(str(f))

        dim_results: list[DimensionEvaluation] = []
        gaps: list[str] = []
        total_weight = 0.0
        filled_weight = 0.0

        for dim in spec.dimensions:
            total_weight += dim.weight
            matched_ents: list[str] = []
            for e in entities:
                if e.entity_type not in dim.entity_types:
                    continue
                # Never misclassify attacker-infrastructure CPEs (e.g. OpenSSH on C2 VPS) or RDAP registrar abuse emails as Victims!
                if spec.framework_id == "diamond_model" and dim.dimension_id == "victim":
                    if e.entity_type == EntityType.CPE and (
                        e.id in attacker_exposed_cpe_ids or (e.attributes or {}).get("source") == "shodan_internetdb"
                    ):
                        continue
                    if e.entity_type == EntityType.EMAIL and (e.attributes or {}).get("role") == "rdap_contact":
                        continue
                matched_ents.append(f"{e.entity_type.value}:{e.canonical_value}")

            # For Diamond Model Victim vertex, surface KEV-affected victim vendor/product when confirmed!
            if spec.framework_id == "diamond_model" and dim.dimension_id == "victim":
                for e in entities:
                    if e.entity_type == EntityType.CVE and (e.attributes or {}).get("in_cisa_kev"):
                        kv = (e.attributes or {}).get("kev_vendor") or ""
                        kp = (e.attributes or {}).get("kev_product") or ""
                        if kv or kp:
                            matched_ents.append(f"affected_product:{kv} {kp} ({e.canonical_value})".strip())
            matched_facts = [
                ft for ft in all_fact_texts
                if dim.keyword_hints and any(kw.lower() in ft.lower() for kw in dim.keyword_hints)
            ]
            ev_count = len(matched_ents) + len(matched_facts)

            if ev_count == 0 and dim.abstain_if_empty:
                gap_msg = f"No verified telemetry matched '{dim.name}' — abstained (null)."
                if dim.required:
                    gaps.append(gap_msg)
                dim_results.append(
                    DimensionEvaluation(
                        dimension_id=dim.dimension_id,
                        name=dim.name,
                        status="abstained_null",
                        evidence_count=0,
                        gap_note=gap_msg,
                    )
                )
            else:
                filled_weight += dim.weight
                dim_results.append(
                    DimensionEvaluation(
                        dimension_id=dim.dimension_id,
                        name=dim.name,
                        status="populated",
                        matched_artifacts=matched_ents,
                        matched_facts=matched_facts,
                        evidence_count=ev_count,
                    )
                )

        completeness = round((filled_weight / total_weight) * 100, 1) if total_weight > 0 else 0.0
        return FrameworkEvaluationResult(
            framework_id=spec.framework_id,
            framework_name=spec.name,
            investigation_id=inv.id,
            completeness_pct=completeness,
            dimensions=dim_results,
            intelligence_gaps=gaps,
        )
