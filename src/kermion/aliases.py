"""Non-Destructive Canonical Threat Actor & Malware Alias Resolution Engine (CF-036, CF-088).

Solves "Vendor Babel" naming fragmentation across:
  GTIG / Mandiant (`UNC` / `APT` / `FIN`) <-> Microsoft (`Storm` / `Typhoon` / `Blizzard` / `Sleet` / `Sandstorm` / `Tempest`)
  <-> CrowdStrike (`Spider` / `Bear` / `Panda` / `Chollima` / `Kitten`) <-> Palo Alto Unit 42 (`* Libra` / `* Taurus`)
  <-> ESET <-> MITRE ATT&CK <-> Malpedia

CRITICAL ANALYTICAL INVARIANT (No Lossy Synonym Flattening):
  Different threat intelligence vendors cluster intrusions using different evidentiary thresholds
  and telemetry visibility. Treating `VendorA == VendorB` as a strict transitive mathematical
  equivalence causes false conflation. Every cluster carries explicit `vendor_scope_notes` and
  `scope_warnings` preserving non-transitive scope boundaries!
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any


@dataclass
class CanonicalCluster:
    canonical_name: str
    entity_kind: str  # intrusion_set | malware
    mitre_id: str | None = None
    motivation: str = "Unknown"
    aliases: list[str] = field(default_factory=list)
    vendor_names: dict[str, str] = field(default_factory=dict)
    vendor_scope_notes: dict[str, str] = field(default_factory=dict)
    scope_warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "canonical_name": self.canonical_name,
            "entity_kind": self.entity_kind,
            "mitre_id": self.mitre_id,
            "motivation": self.motivation,
            "aliases": list(self.aliases),
            "vendor_names": dict(self.vendor_names),
            "vendor_scope_notes": dict(self.vendor_scope_notes),
            "scope_warnings": list(self.scope_warnings),
        }


BUILTIN_CLUSTERS: list[CanonicalCluster] = [
    CanonicalCluster(
        canonical_name="APT29",
        entity_kind="intrusion_set",
        mitre_id="G0016",
        motivation="Espionage (SVR)",
        aliases=["Cozy Bear", "Midnight Blizzard", "NOBELIUM", "UNC2452", "The Dukes", "Cloaked Ursa", "BlueBravo", "Iron Hemlock"],
        vendor_names={
            "GTIG / Mandiant": "APT29 / UNC2452",
            "Microsoft": "Midnight Blizzard (formerly NOBELIUM)",
            "CrowdStrike": "COZY BEAR",
            "Unit 42": "Cloaked Ursa",
            "ESET": "The Dukes",
            "MITRE ATT&CK": "G0016",
        },
        vendor_scope_notes={
            "GTIG / Mandiant": "Tracks sub-clusters (e.g., UNC2452, UNC3524) separately until high-confidence overlap graduates into APT29.",
            "Microsoft": "Midnight Blizzard covers broad SVR cloud/identity & diplomatic targeting operations.",
        },
        scope_warnings=["Sub-cluster boundaries (UNC2452 vs broader APT29) vary across vendors; cite exact campaign TTPs."],
    ),
    CanonicalCluster(
        canonical_name="APT28",
        entity_kind="intrusion_set",
        mitre_id="G0007",
        motivation="Espionage (GRU Unit 26165)",
        aliases=["Fancy Bear", "Forest Blizzard", "STRONTIUM", "Sofacy", "Sednit", "Pawn Storm", "Fighting Ursa", "BlueDelta"],
        vendor_names={
            "GTIG / Mandiant": "APT28",
            "Microsoft": "Forest Blizzard (formerly STRONTIUM)",
            "CrowdStrike": "FANCY BEAR",
            "Unit 42": "Fighting Ursa",
            "ESET": "Sednit",
            "MITRE ATT&CK": "G0007",
        },
        vendor_scope_notes={
            "ESET": "Sednit tracks long-running spear-phishing, credential harvesting, and Roundcube/edge exploits.",
        },
    ),
    CanonicalCluster(
        canonical_name="Sandworm Team",
        entity_kind="intrusion_set",
        mitre_id="G0034",
        motivation="Disruptive / Espionage (GRU Unit 74455)",
        aliases=["APT44", "Seashell Blizzard", "IRIDIUM", "VOODOO BEAR", "TeleBots", "BlackEnergy", "FrozenBarents"],
        vendor_names={
            "GTIG / Mandiant": "APT44 (Sandworm)",
            "Microsoft": "Seashell Blizzard (formerly IRIDIUM)",
            "CrowdStrike": "VOODOO BEAR",
            "Unit 42": "FrozenBarents",
            "ESET": "Sandworm / TeleBots",
            "MITRE ATT&CK": "G0034",
        },
        vendor_scope_notes={
            "GTIG / Mandiant": "Graduated Sandworm operations to APT44 while separating hacktivist persona overlays.",
        },
        scope_warnings=["Distinguish core GRU Unit 74455 operations from Telegram hacktivist personas amplified by the unit."],
    ),
    CanonicalCluster(
        canonical_name="Turla",
        entity_kind="intrusion_set",
        mitre_id="G0010",
        motivation="Espionage (FSB Center 16)",
        aliases=["Secret Blizzard", "KRYPTON", "VENOMOUS BEAR", "Waterbug", "Uroburos", "Snake", "Iron Hunter"],
        vendor_names={
            "GTIG / Mandiant": "Turla",
            "Microsoft": "Secret Blizzard (formerly KRYPTON)",
            "CrowdStrike": "VENOMOUS BEAR",
            "ESET": "Turla",
            "MITRE ATT&CK": "G0010",
        },
        scope_warnings=["Turla frequently hijacks third-party C2 infrastructure (e.g., OilRig/Storm infrastructure) — beware false-flag overlap!"],
    ),
    CanonicalCluster(
        canonical_name="Volt Typhoon",
        entity_kind="intrusion_set",
        mitre_id="G1017",
        motivation="Critical-Infrastructure Pre-Positioning / Espionage",
        aliases=["Bronze Silhouette", "Vanguard Panda", "UNC3236", "Insidious Taurus", "Voltzite"],
        vendor_names={
            "GTIG / Mandiant": "UNC3236 (partial overlap)",
            "Microsoft": "Volt Typhoon",
            "CrowdStrike": "VANGUARD PANDA",
            "Unit 42": "Insidious Taurus",
            "MITRE ATT&CK": "G1017",
        },
        vendor_scope_notes={
            "Microsoft": "Volt Typhoon specifically tracks PRC living-off-the-land critical-infrastructure pre-positioning.",
            "GTIG / Mandiant": "UNC3236 overlaps with portions of Volt Typhoon; SOHO ORB relay infrastructure (KV-botnet) may be shared.",
        },
        scope_warnings=["NON-TRANSITIVE OVERLAP: SOHO router ORB relays are shared across multiple PRC clusters; do not equate UNC3236 == Volt Typhoon unconditionally."],
    ),
    CanonicalCluster(
        canonical_name="Salt Typhoon",
        entity_kind="intrusion_set",
        mitre_id="G1045",
        motivation="Telecom & Lawful-Intercept Espionage",
        aliases=["GhostEmperor", "FamousSparrow", "UNC2286", "Earth Estries", "Operator Panda", "RedMike"],
        vendor_names={
            "GTIG / Mandiant": "UNC2286 (partial overlap)",
            "Microsoft": "Salt Typhoon",
            "CrowdStrike": "OPERATOR PANDA",
            "ESET": "FamousSparrow (subset)",
            "MITRE ATT&CK": "G1045",
        },
        vendor_scope_notes={
            "ESET": "FamousSparrow tracks Exchange/edge exploitation subset that overlaps with Salt Typhoon telecom targeting.",
        },
        scope_warnings=["NON-TRANSITIVE OVERLAP: Salt Typhoon, GhostEmperor, Earth Estries, and FamousSparrow share tooling/targets but have distinct vendor scoping."],
    ),
    CanonicalCluster(
        canonical_name="APT41",
        entity_kind="intrusion_set",
        mitre_id="G0096",
        motivation="Dual Espionage & Financially Motivated Operations",
        aliases=["Brass Typhoon", "BARIUM", "WICKED PANDA", "Winnti", "Earth Baku", "HOODOO", "Blackfly"],
        vendor_names={
            "GTIG / Mandiant": "APT41",
            "Microsoft": "Brass Typhoon (formerly BARIUM)",
            "CrowdStrike": "WICKED PANDA",
            "ESET": "Winnti Group (overlapping umbrella)",
            "MITRE ATT&CK": "G0096",
        },
        scope_warnings=["Winnti/ShadowPad malware is shared across multiple PRC contractors; malware family alone does not prove APT41."],
    ),
    CanonicalCluster(
        canonical_name="UNC5221",
        entity_kind="intrusion_set",
        mitre_id=None,
        motivation="Espionage (Edge Appliance Zero-Day / BRICKSTORM)",
        aliases=["VerdantBamboo", "UNC5221 / BRICKSTORM", "Silk Typhoon (overlapping edge-ops reporting)"],
        vendor_names={
            "GTIG / Mandiant": "UNC5221",
            "Microsoft": "Tracked across overlapping edge-exploitation clusters",
        },
        vendor_scope_notes={
            "GTIG / Mandiant": "UNC5221 tracks suspected PRC-nexus zero-day exploitation of Ivanti Connect Secure & edge appliances deploying BRICKSTORM.",
        },
        scope_warnings=["Keep UNC5221 distinct from UNC6201 unless corroborated beyond shared SOHO ORB relay infrastructure."],
    ),
    CanonicalCluster(
        canonical_name="UNC6201",
        entity_kind="intrusion_set",
        mitre_id=None,
        motivation="Espionage (Appliance Zero-Day / Virtualization / GRIMBOLT)",
        aliases=["UNC6201 / GRIMBOLT"],
        vendor_names={"GTIG / Mandiant": "UNC6201"},
        vendor_scope_notes={"GTIG / Mandiant": "Tracks edge/virtualization intrusions deploying GRIMBOLT & SNI-masquerading VPS nodes."},
    ),
    CanonicalCluster(
        canonical_name="VAPOR PANDA",
        entity_kind="intrusion_set",
        mitre_id=None,
        motivation="AI-Accelerated Espionage / Intrusion",
        aliases=["Vapor Panda", "ARTEX-VAPOR"],
        vendor_names={"CrowdStrike": "VAPOR PANDA"},
    ),
    CanonicalCluster(
        canonical_name="Lazarus Group",
        entity_kind="intrusion_set",
        mitre_id="G0032",
        motivation="Espionage & Financial / Crypto Theft (RGB)",
        aliases=["Hidden Cobra", "Diamond Sleet", "Labyrinth Chollima", "Zinc", "UNC2970", "TraderTraitor", "Andariel (sub-cluster)"],
        vendor_names={
            "GTIG / Mandiant": "APT38 / UNC2970 / UNC4899 (sub-clusters)",
            "Microsoft": "Diamond Sleet (formerly ZINC) / Sapphire Sleet",
            "CrowdStrike": "LABYRINTH CHOLLIMA",
            "Unit 42": "Jumpy Pisces",
            "ESET": "Lazarus",
            "MITRE ATT&CK": "G0032",
        },
        scope_warnings=["Lazarus is a broad umbrella; GTIG and Microsoft separate crypto-theft (APT38/TraderTraitor/Sapphire Sleet) from defense espionage (Diamond Sleet/UNC2970)."],
    ),
    CanonicalCluster(
        canonical_name="Kimsuky",
        entity_kind="intrusion_set",
        mitre_id="G0094",
        motivation="Espionage (DPRK Reconnaissance)",
        aliases=["APT43", "Emerald Sleet", "THALLIUM", "VELVET CHOLLIMA", "Black Banshee", "Springtail"],
        vendor_names={
            "GTIG / Mandiant": "APT43",
            "Microsoft": "Emerald Sleet (formerly THALLIUM)",
            "CrowdStrike": "VELVET CHOLLIMA",
            "Unit 42": "Gleaming Pisces",
            "ESET": "Kimsuky",
            "MITRE ATT&CK": "G0094",
        },
    ),
    CanonicalCluster(
        canonical_name="APT35",
        entity_kind="intrusion_set",
        mitre_id="G0059",
        motivation="Espionage (IRGC)",
        aliases=["Charming Kitten", "Mint Sandstorm", "PHOSPHORUS", "CHARMING KITTEN", "COBALT ILLUSION", "TA453", "Educated Manticore"],
        vendor_names={
            "GTIG / Mandiant": "APT35 / APT42 (overlapping sub-units)",
            "Microsoft": "Mint Sandstorm (formerly PHOSPHORUS)",
            "CrowdStrike": "CHARMING KITTEN",
            "Unit 42": "Educated Manticore",
            "MITRE ATT&CK": "G0059",
        },
        scope_warnings=["GTIG distinguishes APT42 (social-engineering/cloud credential theft) from APT35 (edge exploitation/espionage), whereas Microsoft groups overlapping ops under Mint Sandstorm."],
    ),
    CanonicalCluster(
        canonical_name="OilRig",
        entity_kind="intrusion_set",
        mitre_id="G0049",
        motivation="Espionage (MOIS)",
        aliases=["APT34", "Hazel Sandstorm", "EUROPIUM", "HELIX KITTEN", "Crambus", "Earth Simnavaz"],
        vendor_names={
            "GTIG / Mandiant": "APT34",
            "Microsoft": "Hazel Sandstorm (formerly EUROPIUM)",
            "CrowdStrike": "HELIX KITTEN",
            "ESET": "OilRig",
            "MITRE ATT&CK": "G0049",
        },
    ),
    CanonicalCluster(
        canonical_name="Scattered Spider",
        entity_kind="intrusion_set",
        mitre_id="G1015",
        motivation="Financial / SaaS & Cloud Identity Extortion",
        aliases=["Octo Tempest", "UNC3944", "Scattered Swine", "0ktapus", "Muddled Libra", "Storm-0875"],
        vendor_names={
            "GTIG / Mandiant": "UNC3944",
            "Microsoft": "Octo Tempest (formerly DEV-0875 / Storm-0875)",
            "CrowdStrike": "SCATTERED SPIDER",
            "Unit 42": "Muddled Libra",
            "MITRE ATT&CK": "G1015",
        },
        vendor_scope_notes={
            "GTIG / Mandiant": "UNC3944 tracks the specific identity/helpdesk-vishing intrusion set, separating RaaS brand handoffs (BlackCat/RansomHub/Qilin).",
        },
        scope_warnings=["Scattered Spider is a loose English-speaking collective ('The Com'); sub-crews rotate across RaaS brands."],
    ),
    CanonicalCluster(
        canonical_name="UNC5537",
        entity_kind="intrusion_set",
        mitre_id=None,
        motivation="Financial / Cloud Data-Warehouse Extortion (Snowflake)",
        aliases=["UNC5537 / Snowflake Extortion"],
        vendor_names={"GTIG / Mandiant": "UNC5537"},
        vendor_scope_notes={"GTIG / Mandiant": "Tracks mass infostealer-credential replay against single-factor Snowflake customer tenants."},
    ),
    CanonicalCluster(
        canonical_name="FIN7",
        entity_kind="intrusion_set",
        mitre_id="G0046",
        motivation="Financial / Ransomware & Extortion",
        aliases=["Sangria Tempest", "ELBRUS", "CARBON SPIDER", "Carbanak (historical overlap)"],
        vendor_names={
            "GTIG / Mandiant": "FIN7",
            "Microsoft": "Sangria Tempest (formerly ELBRUS)",
            "CrowdStrike": "CARBON SPIDER",
            "MITRE ATT&CK": "G0046",
        },
    ),
    CanonicalCluster(
        canonical_name="FIN11",
        entity_kind="intrusion_set",
        mitre_id="G0092",
        motivation="Financial / Cl0p Extortion (TA505 Ecosystem)",
        aliases=["Lace Tempest", "DEV-0950", "TA505", "GRACEFUL SPIDER", "Cl0p"],
        vendor_names={
            "GTIG / Mandiant": "FIN11",
            "Microsoft": "Lace Tempest",
            "CrowdStrike": "GRACEFUL SPIDER",
            "MITRE ATT&CK": "G0092",
        },
        scope_warnings=["TA505, FIN11, and Cl0p extortion affiliates have overlapping supply chains — verify specific exploit/exfil lineage."],
    ),
    CanonicalCluster(
        canonical_name="Lumma Stealer",
        entity_kind="malware",
        mitre_id="S1213",
        motivation="Financial / Infostealer MaaS",
        aliases=["Lumma", "LummaC2", "LummaC2 Stealer"],
        vendor_names={"Malpedia": "win.lumma", "MITRE ATT&CK": "S1213"},
        scope_warnings=["Commodity MaaS sold to hundreds of affiliates — binary family alone does NOT attribute an operator."],
    ),
    CanonicalCluster(
        canonical_name="BRICKSTORM",
        entity_kind="malware",
        mitre_id=None,
        motivation="Espionage Backdoor (Go / Appliance)",
        aliases=["BrickStorm", "BRICKSTORM Backdoor"],
        vendor_names={"GTIG / Mandiant": "BRICKSTORM"},
    ),
    CanonicalCluster(
        canonical_name="GRIMBOLT",
        entity_kind="malware",
        mitre_id=None,
        motivation="Espionage Backdoor (C# / Native AOT)",
        aliases=["Grimbolt", "GRIMBOLT Backdoor"],
        vendor_names={"GTIG / Mandiant": "GRIMBOLT"},
    ),
    CanonicalCluster(
        canonical_name="StealC",
        entity_kind="malware",
        mitre_id=None,
        motivation="Financial / Infostealer MaaS",
        aliases=["StealC Stealer", "Stealc"],
        vendor_names={"Malpedia": "win.stealc"},
        scope_warnings=["Commodity MaaS infostealer; pivot on affiliate build_id/RC4 key rather than family name."],
    ),
]


class AliasResolver:
    """Canonical Vendor-Babel cross-walk preserving non-destructive `possible_alias_of` & scope notes."""

    def __init__(self) -> None:
        self._by_key: dict[str, CanonicalCluster] = {}
        self._clusters: list[CanonicalCluster] = []
        for cluster in BUILTIN_CLUSTERS:
            self.register(cluster)

    def register(self, cluster: CanonicalCluster) -> None:
        if cluster not in self._clusters:
            self._clusters.append(cluster)
        self._by_key[cluster.canonical_name.lower()] = cluster
        if cluster.mitre_id:
            self._by_key[cluster.mitre_id.lower()] = cluster
        for alias in cluster.aliases:
            self._by_key[alias.lower()] = cluster
        for vname in cluster.vendor_names.values():
            clean = vname.split("(")[0].strip().lower()
            if clean and clean not in self._by_key:
                self._by_key[clean] = cluster

    def resolve(self, raw_name: str) -> CanonicalCluster | None:
        q = raw_name.strip().lower()
        exact = self._by_key.get(q)
        if exact is not None:
            return exact
        # Partial fallback for compound vendor labels like "UNC2452" inside "APT29 / UNC2452"
        for k, cl in self._by_key.items():
            if len(q) >= 4 and (q == k or f" {q} " in f" {k} "):
                return cl
        return None

    def translate_vendor_babel(
        self,
        raw_name: str,
        *,
        target_vendor: str | None = None,
    ) -> dict[str, Any]:
        """Translate an actor/malware name across GTIG, Microsoft, CrowdStrike, Unit 42, ESET & ATT&CK without flattening scope."""
        cl = self.resolve(raw_name)
        if cl is None:
            return {
                "found": False,
                "query": raw_name,
                "message": f"No canonical Vendor-Babel entry found for '{raw_name}'. Treat as an unlinked UNC cluster.",
            }
        target_translation = None
        if target_vendor:
            tv_low = target_vendor.strip().lower()
            for v_key, v_val in cl.vendor_names.items():
                if tv_low in v_key.lower():
                    target_translation = {"vendor": v_key, "name": v_val}
                    break
        return {
            "found": True,
            "query": raw_name,
            "canonical_name": cl.canonical_name,
            "entity_kind": cl.entity_kind,
            "mitre_id": cl.mitre_id,
            "motivation": cl.motivation,
            "vendor_names": dict(cl.vendor_names),
            "target_translation": target_translation,
            "aliases": list(cl.aliases),
            "vendor_scope_notes": dict(cl.vendor_scope_notes),
            "scope_warnings": list(cl.scope_warnings),
            "non_transitive_notice": (
                "Vendor clusters represent overlapping analytical perspectives, NOT guaranteed 1:1 equivalence. "
                "Verify shared infrastructure/capability receipts before merging cases."
            ),
        }

    def list_clusters(self) -> list[dict[str, Any]]:
        return [c.to_dict() for c in self._clusters]

    def load_mitre_attack_stix_json(self, path: str | Path) -> int:
        """Ingest official MITRE ATT&CK STIX 2.1 `enterprise-attack.json` intrusion-sets & malware."""
        bundle = json.loads(Path(path).read_text(encoding="utf-8"))
        added = 0
        for obj in bundle.get("objects", []):
            stype = obj.get("type")
            if stype not in ("intrusion-set", "malware") or obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            name = obj.get("name")
            if not name:
                continue
            ext_id = None
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack":
                    ext_id = ref.get("external_id")
                    break
            aliases = list(obj.get("aliases") or obj.get("x_mitre_aliases") or [])
            self.register(
                CanonicalCluster(
                    canonical_name=str(name),
                    entity_kind="intrusion_set" if stype == "intrusion-set" else "malware",
                    mitre_id=ext_id,
                    aliases=[str(a) for a in aliases if str(a).lower() != str(name).lower()],
                )
            )
            added += 1
        return added
