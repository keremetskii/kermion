"""Non-Destructive Canonical Threat Actor & Malware Alias Resolution Engine.

Solves vendor naming fragmentation (`APT29` = `Cozy Bear` = `Midnight Blizzard` = `Nobelium` = `UNC2452`)
WITHOUT destructively collapsing campaign-specific procedure notes (solving OpenCTI's well-known
context-loss problem). Also supports syncing official MITRE ATT&CK STIX 2.1 bundles directly!
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path


@dataclass
class CanonicalCluster:
    canonical_name: str
    entity_kind: str  # intrusion_set | malware
    mitre_id: str | None = None
    motivation: str = "Unknown"
    aliases: list[str] = field(default_factory=list)
    vendor_names: dict[str, str] = field(default_factory=dict)


BUILTIN_CLUSTERS: list[CanonicalCluster] = [
    CanonicalCluster(
        canonical_name="APT29",
        entity_kind="intrusion_set",
        mitre_id="G0016",
        motivation="Espionage",
        aliases=["Cozy Bear", "Midnight Blizzard", "NOBELIUM", "UNC2452", "The Dukes", "Cloaked Ursa", "BlueBravo"],
        vendor_names={"Microsoft": "Midnight Blizzard", "CrowdStrike": "COZY BEAR", "Mandiant": "APT29 / UNC2452"},
    ),
    CanonicalCluster(
        canonical_name="APT28",
        entity_kind="intrusion_set",
        mitre_id="G0007",
        motivation="Espionage",
        aliases=["Fancy Bear", "Forest Blizzard", "STRONTIUM", "Sofacy", "Sednit", "Pawn Storm", "Fighting Ursa"],
        vendor_names={"Microsoft": "Forest Blizzard", "CrowdStrike": "FANCY BEAR", "Mandiant": "APT28"},
    ),
    CanonicalCluster(
        canonical_name="Volt Typhoon",
        entity_kind="intrusion_set",
        mitre_id="G1017",
        motivation="Pre-positioning / Espionage",
        aliases=["Bronze Silhouette", "Vanguard Panda", "UNC3236", "Insidious Taurus"],
        vendor_names={"Microsoft": "Volt Typhoon", "CrowdStrike": "VANGUARD PANDA", "PaloAlto": "Insidious Taurus"},
    ),
    CanonicalCluster(
        canonical_name="Salt Typhoon",
        entity_kind="intrusion_set",
        mitre_id="G1045",
        motivation="Telecom Espionage",
        aliases=["GhostEmperor", "FamousSparrow", "UNC2286", "Earth Estries", "Operator Panda"],
        vendor_names={"Microsoft": "Salt Typhoon", "CrowdStrike": "OPERATOR PANDA"},
    ),
    CanonicalCluster(
        canonical_name="VAPOR PANDA",
        entity_kind="intrusion_set",
        mitre_id=None,
        motivation="AI-Accelerated Espionage / Intrusion (ARTEX 2026)",
        aliases=["Vapor Panda", "ARTEX-VAPOR"],
        vendor_names={"CrowdStrike": "VAPOR PANDA"},
    ),
    CanonicalCluster(
        canonical_name="Lazarus Group",
        entity_kind="intrusion_set",
        mitre_id="G0032",
        motivation="Espionage / Financial",
        aliases=["Hidden Cobra", "Diamond Sleet", "Labyrinth Chollima", "Zinc", "UNC2970"],
        vendor_names={"Microsoft": "Diamond Sleet", "CrowdStrike": "LABYRINTH CHOLLIMA"},
    ),
    CanonicalCluster(
        canonical_name="Scattered Spider",
        entity_kind="intrusion_set",
        mitre_id="G1015",
        motivation="Financial / Extortion",
        aliases=["Octo Tempest", "UNC3944", "Scattered Swine", "0ktapus", "Muddled Libra"],
        vendor_names={"Microsoft": "Octo Tempest", "Mandiant": "UNC3944", "CrowdStrike": "SCATTERED SPIDER"},
    ),
    CanonicalCluster(
        canonical_name="Lumma Stealer",
        entity_kind="malware",
        mitre_id="S1213",
        motivation="Financial / Infostealer MaaS",
        aliases=["Lumma", "LummaC2", "LummaC2 Stealer"],
        vendor_names={"Malpedia": "win.lumma"},
    ),
    CanonicalCluster(
        canonical_name="UNC5221",
        entity_kind="intrusion_set",
        mitre_id=None,
        motivation="Espionage (Edge Appliance / Zero-Day)",
        aliases=["VerdantBamboo", "UNC5221 / BRICKSTORM"],
        vendor_names={"Mandiant / GTIG": "UNC5221"},
    ),
    CanonicalCluster(
        canonical_name="UNC6201",
        entity_kind="intrusion_set",
        mitre_id=None,
        motivation="Espionage (Appliance Zero-Day / Virtualization)",
        aliases=["UNC6201 / GRIMBOLT"],
        vendor_names={"Mandiant / GTIG": "UNC6201"},
    ),
    CanonicalCluster(
        canonical_name="BRICKSTORM",
        entity_kind="malware",
        mitre_id=None,
        motivation="Espionage Backdoor (Go / Appliance)",
        aliases=["BrickStorm", "BRICKSTORM Backdoor"],
        vendor_names={"Mandiant / GTIG": "BRICKSTORM"},
    ),
    CanonicalCluster(
        canonical_name="GRIMBOLT",
        entity_kind="malware",
        mitre_id=None,
        motivation="Espionage Backdoor (C# / Native AOT)",
        aliases=["Grimbolt", "GRIMBOLT Backdoor"],
        vendor_names={"Mandiant / GTIG": "GRIMBOLT"},
    ),
    CanonicalCluster(
        canonical_name="StealC",
        entity_kind="malware",
        mitre_id=None,
        motivation="Financial / Infostealer MaaS",
        aliases=["StealC Stealer", "Stealc"],
        vendor_names={"Malpedia": "win.stealc"},
    ),
]


class AliasResolver:
    """Canonical cross-walk preserving non-destructive `possible_alias_of` semantics."""

    def __init__(self) -> None:
        self._by_key: dict[str, CanonicalCluster] = {}
        for cluster in BUILTIN_CLUSTERS:
            self.register(cluster)

    def register(self, cluster: CanonicalCluster) -> None:
        self._by_key[cluster.canonical_name.lower()] = cluster
        if cluster.mitre_id:
            self._by_key[cluster.mitre_id.lower()] = cluster
        for alias in cluster.aliases:
            self._by_key[alias.lower()] = cluster

    def resolve(self, raw_name: str) -> CanonicalCluster | None:
        return self._by_key.get(raw_name.strip().lower())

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
