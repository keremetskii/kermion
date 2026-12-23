"""Synchronized Multi-Audience Intelligence Compilers (One Verified Graph -> 4 Outputs).

Compiles a single verified Dual-Graph investigation into:
1. Technical Campaign Dossier (Markdown: BLUF, Diamond Model, Pivot Hygiene Log,
   Silent Overlaps, ACH Matrix + Linchpins, Provenance-Backed SHA-256 Receipt Appendix)
2. OASIS STIX 2.1 JSON Bundle (via official `stix2` library with TLP 2.0 markings)
3. MITRE ATT&CK Navigator v4.5 JSON Layer
4. Provenance-Linked Detection Scaffolds (Sigma YAML + YARA-X rules citing exact receipt SHA-256)
"""

from __future__ import annotations

import json
import re
from typing import Any

import stix2

from .ach import ACHEvaluation
from .models import (
    EntityRecord,
    EntityType,
    ExplorationNodeType,
    HygieneAction,
    TLPLevel,
)
from .storage import DualGraphStore, SilentOverlap


TLP_MARKING_MAP = {
    TLPLevel.CLEAR: stix2.TLP_WHITE,
    TLPLevel.GREEN: stix2.TLP_GREEN,
    TLPLevel.AMBER: stix2.TLP_AMBER,
    TLPLevel.AMBER_STRICT: stix2.TLP_AMBER,
    TLPLevel.RED: stix2.TLP_RED,
}


def export_markdown_dossier(
    store: DualGraphStore,
    investigation_id: str,
    ach: ACHEvaluation | None = None,
    overlaps: list[SilentOverlap] | None = None,
) -> str:
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = store.get_investigation_entities(inv.id)
    rels = store.get_investigation_relationships(inv.id)
    receipts = store.get_investigation_receipts(inv.id)
    hygiene_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.HYGIENE_BLOCK)
    hint_nodes = store.get_exploration_nodes(inv.id, ExplorationNodeType.HINT)
    chain_ok, chain_len, chain_msg = store.verify_audit_chain()

    entity_by_id = {e.id: e for e in entities}
    receipt_by_id = {r.id: r for r in receipts}

    ips = [e for e in entities if e.entity_type == EntityType.IP and e.hygiene_status == HygieneAction.ALLOW]
    domains = [e for e in entities if e.entity_type == EntityType.DOMAIN and e.hygiene_status == HygieneAction.ALLOW]
    cves = [e for e in entities if e.entity_type == EntityType.CVE]
    ttps = [e for e in entities if e.entity_type == EntityType.ATTACK_PATTERN]
    exfil = [e for e in entities if e.entity_type in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK)]
    hashes = [e for e in entities if e.entity_type == EntityType.SHA256]

    lines: list[str] = [
        f"# Campaign Dossier: {inv.title}",
        "",
        f"**Investigation ID:** `{inv.id}`  ",
        f"**TLP / PAP:** `TLP:{inv.tlp_level.value}` · `{inv.pap_mode.value}`  ",
        f"**Seed:** `{inv.seed_type.value}:{inv.seed_value}`  ",
        f"**Status:** `{inv.status}` (intents executed: `{inv.intents_executed}/{inv.max_intents}`, max hops: `{inv.max_hops}`)  ",
        f"**Cryptographic Audit Ledger:** `{'VERIFIED' if chain_ok else 'FAILED'}` ({chain_len} entries) — {chain_msg}",
        "",
        "---",
        "",
        "## 1. Executive BLUF",
        f"* **Objective:** {inv.objective}",
        f"* **Observed Scope:** `{len(entities)}` deduplicated entities (`{len(domains)}` clean domains, `{len(ips)}` clean IPs, `{len(hashes)}` file hashes, `{len(exfil)}` exfil channels, `{len(cves)}` CVEs, `{len(ttps)}` ATT&CK TTPs) backed by `{len(receipts)}` immutable SHA-256 evidence receipts.",
        f"* **Pivot Hygiene Protections Triggered:** `{len(hygiene_nodes)}` noise/CDN/sinkhole/metadata trap(s) intercepted before graph expansion.",
    ]

    if ach and ach.leading_hypothesis:
        lines.append(
            f"* **ACH Leading Hypothesis:** **{ach.leading_hypothesis.code}** — {ach.leading_hypothesis.statement} "
            f"(margin to runner-up: `{ach.margin_to_runner_up}`, linchpins detected: `{len(ach.linchpins)}`)."
        )
    if overlaps:
        lines.append(
            f"* **Cross-Campaign Silent Overlaps:** `{len(overlaps)}` rare shared artifact(s) linked to prior investigations!"
        )

    lines.extend([
        "",
        "## 2. Diamond Model Summary",
        "| Quadrant | Verified Artifacts (Evidence-Anchored) |",
        "| :--- | :--- |",
        f"| **Infrastructure** | Domains: {', '.join(f'`{d.canonical_value}`' for d in domains[:8]) or '—'} · Clean IPs: {', '.join(f'`{i.canonical_value}`' for i in ips[:8]) or '—'} |",
        f"| **Capability** | Hashes: {', '.join(f'`{h.canonical_value[:16]}...`' for h in hashes[:5]) or '—'} · Exfil: {', '.join(f'`{x.entity_type.value}`' for x in exfil[:5]) or '—'} · CVEs: {', '.join(f'`{c.canonical_value}`' for c in cves[:5]) or '—'} · ATT&CK: {', '.join(f'`{t.canonical_value}`' for t in ttps[:8]) or '—'} |",
        f"| **Adversary** | {ach.leading_hypothesis.statement if (ach and ach.leading_hypothesis) else 'Unattributed (`INSUFFICIENT_EVIDENCE` — abstained by policy)'} |",
        f"| **Victim / Scope** | Derived from investigation objective: {inv.objective} |",
        "",
    ])

    if hint_nodes:
        lines.append("## 3. Analyst HITL Steering Hints")
        for h in hint_nodes:
            lines.append(f"* `{h.created_at}` — {h.content.get('hint', '')}")
        lines.append("")

    if hygiene_nodes:
        lines.extend([
            "## 4. Pivot Hygiene Interventions (Blocked / Rerouted Traps)",
            "| Entity | Category | Quality Score | Reason & Auto-Reroute |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for hn in hygiene_nodes:
            c = hn.content
            reroutes = ", ".join(c.get("reroute_suggestions", [])) or "none"
            lines.append(
                f"| `{c.get('entity_type')}:{c.get('value')}` | `{c.get('category')}` | `{c.get('pivot_quality_score')}` | "
                f"{c.get('reason')} *(reroute: {reroutes})* |"
            )
        lines.append("")

    if overlaps:
        lines.extend([
            "## 5. Cross-Campaign Silent Overlaps (Institutional Memory)",
            "| Shared High-Signal Entity | Pivot Quality | Prior Investigation(s) |",
            "| :--- | :--- | :--- |",
        ])
        for ov in overlaps:
            lines.append(
                f"| `{ov.entity.entity_type.value}:{ov.entity.canonical_value}` | `{ov.entity.pivot_quality_score}` | "
                f"{', '.join(ov.overlapping_titles)} |"
            )
        lines.append("")

    if ach and ach.ranked_hypotheses:
        lines.extend([
            "## 6. Analysis of Competing Hypotheses (ACH) & Linchpin Sensitivity",
            "| Rank | Code | Hypothesis | Devil's Advocate | Inconsistency Penalty (Lower = Stronger) |",
            "| :--- | :--- | :--- | :--- | :--- |",
        ])
        for idx, (hyp, penalty) in enumerate(ach.ranked_hypotheses, start=1):
            lines.append(
                f"| {idx} | **{hyp.code}** | {hyp.statement} | {'Yes' if hyp.is_devils_advocate else 'No'} | `{penalty}` |"
            )
        if ach.low_diagnosticity_noise:
            lines.append(
                f"\n> **Low-Diagnosticity Noise Down-Weighted:** {', '.join(ach.low_diagnosticity_noise)}"
            )
        if ach.linchpins:
            lines.append("\n### Linchpin Sensitivity Flip-Tests")
            for lp in ach.linchpins:
                lines.append(f"* **LINCHPIN:** {lp.explanation}")
        lines.append("")

    lines.extend([
        "## 7. Provenance-Anchored Relationships",
        "| Source | Relation | Target | Admiralty | Receipt SHA-256 (prefix) |",
        "| :--- | :--- | :--- | :--- | :--- |",
    ])
    if rels:
        for r in rels:
            s = entity_by_id.get(r.source_entity_id)
            t = entity_by_id.get(r.target_entity_id)
            rec = receipt_by_id.get(r.evidence_receipt_id)
            s_lbl = f"{s.entity_type.value}:{s.canonical_value}" if s else r.source_entity_id
            t_lbl = f"{t.entity_type.value}:{t.canonical_value}" if t else r.target_entity_id
            sha = rec.content_sha256[:12] if rec else "missing"
            lines.append(f"| `{s_lbl}` | `{r.rel_type.value}` | `{t_lbl}` | `{r.admiralty_grade}` | `{sha}` |")
    else:
        lines.append("| — | — | No relationships recorded | — | — |")

    lines.extend([
        "",
        "## 8. Immutable Evidence Receipt Appendix",
        "| Receipt ID | Source | Reliability | Root Origin | Tainted | Prompt Injection | SHA-256 |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for rec in receipts:
        lines.append(
            f"| `{rec.id[:8]}` | `{rec.source_name}` | `{rec.source_reliability}` | `{rec.root_origin_id}` | "
            f"{'Yes' if rec.tainted_untrusted else 'No'} | {'ALERT' if rec.prompt_injection_hit else 'Clean'} | "
            f"`{rec.content_sha256[:16]}` |"
        )

    return "\n".join(lines) + "\n"


def export_stix21_bundle(store: DualGraphStore, investigation_id: str) -> str:
    """Compile verified entities & relationships into a valid OASIS STIX 2.1 JSON bundle."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = store.get_investigation_entities(inv.id)
    rels = store.get_investigation_relationships(inv.id)
    receipts = store.get_investigation_receipts(inv.id)
    marking = TLP_MARKING_MAP[inv.tlp_level]

    objects: list[Any] = [marking]
    campaign = stix2.Campaign(
        name=inv.title,
        description=f"{inv.objective} (Kermion Investigation ID: {inv.id}; {len(receipts)} SHA-256 receipts)",
        object_marking_refs=[marking.id],
    )
    objects.append(campaign)

    stix_id_map: dict[str, str] = {}
    for ent in entities:
        # Exclude blocked sinkholes/RFC1918/parking noise from exported actionable STIX observables
        if ent.hygiene_status == HygieneAction.BLOCK:
            continue
        obj = _entity_to_stix_object(ent, marking.id)
        if obj is not None:
            objects.append(obj)
            stix_id_map[ent.id] = obj.id

    for r in rels:
        s_sid = stix_id_map.get(r.source_entity_id)
        t_sid = stix_id_map.get(r.target_entity_id)
        if s_sid and t_sid:
            # STIX 2.1 SROs cleanly connect SDOs/SCOs
            sro = stix2.Relationship(
                relationship_type=r.rel_type.value.replace("_", "-"),
                source_ref=s_sid,
                target_ref=t_sid,
                description=f"Admiralty={r.admiralty_grade}; ReceiptID={r.evidence_receipt_id}; {r.campaign_note or ''}",
                confidence=r.confidence,
                object_marking_refs=[marking.id],
            )
            objects.append(sro)

    # Preserve full evidence provenance summary as a STIX Note attached to the Campaign
    receipt_summary = "\n".join(
        f"- {r.source_name} ({r.source_reliability}) sha256={r.content_sha256[:16]} query={r.query_ref}"
        for r in receipts
    )
    note = stix2.Note(
        abstract="Kermion SHA-256 Evidence Receipt Provenance",
        content=receipt_summary or "No external receipts collected.",
        object_refs=[campaign.id],
        object_marking_refs=[marking.id],
    )
    objects.append(note)

    bundle = stix2.Bundle(objects=objects, allow_custom=True)
    return bundle.serialize(pretty=True)


def import_stix21_bundle(
    store: DualGraphStore,
    investigation_id: str,
    stix_json: str | dict[str, Any],
    source_label: str = "stix21_import",
) -> dict[str, int]:
    """Deterministically import an OASIS STIX 2.1 JSON bundle into Kermion's Dual-Graph with SHA-256 receipt."""
    from .admiralty import lookup_source_reliability
    from .hygiene import PivotHygieneEngine
    from .models import EvidenceReceipt, NodeStatus, RelationshipType

    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    bundle_data = json.loads(stix_json) if isinstance(stix_json, str) else dict(stix_json)
    objs = bundle_data.get("objects", [])
    if not isinstance(objs, list):
        raise ValueError("Invalid STIX 2.1 bundle: missing 'objects' list.")

    receipt = EvidenceReceipt.mint(
        investigation_id=inv.id,
        source_name="stix21_import",
        source_reliability=lookup_source_reliability("sandbox_json_ingest"),
        query_ref=f"stix21://{source_label}",
        raw_payload={"source_label": source_label, "object_count": len(objs), "bundle_id": bundle_data.get("id")},
        tlp_level=inv.tlp_level,
        root_origin_id=f"stix21:{bundle_data.get('id') or source_label}",
        tainted_untrusted=True,
    )
    store.save_receipt(receipt)

    hygiene = PivotHygieneEngine()
    stix_id_to_entity: dict[str, EntityRecord] = {}
    entities_imported = 0
    rels_imported = 0

    fact_node = store.add_exploration_node(
        investigation_id=inv.id,
        node_type=ExplorationNodeType.FACT,
        title=f"STIX 2.1 Bundle Import: {source_label}",
        status=NodeStatus.COMPLETED,
        hop_depth=0,
        content={"facts": [f"Imported STIX 2.1 bundle '{source_label}' containing {len(objs)} object(s)."]},
        admiralty_grade="B2",
        evidence_receipt_id=receipt.id,
    )

    stix_type_map: dict[str, EntityType] = {
        "ipv4-addr": EntityType.IP,
        "ipv6-addr": EntityType.IP,
        "domain-name": EntityType.DOMAIN,
        "url": EntityType.URL,
        "vulnerability": EntityType.CVE,
        "malware": EntityType.MALWARE,
        "intrusion-set": EntityType.INTRUSION_SET,
        "campaign": EntityType.CAMPAIGN,
    }

    for obj in objs:
        if not isinstance(obj, dict):
            continue
        stype = str(obj.get("type", "")).lower()
        sid = str(obj.get("id", ""))
        etype: EntityType | None = None
        val: str | None = None

        if stype in stix_type_map:
            etype = stix_type_map[stype]
            raw_v = obj.get("value") or obj.get("name")
            val = str(raw_v).strip() if raw_v else None
        elif stype == "file":
            hashes = obj.get("hashes") or {}
            if isinstance(hashes, dict) and hashes.get("SHA-256"):
                etype = EntityType.SHA256
                val = str(hashes["SHA-256"]).strip().lower()
        elif stype == "autonomous-system" and obj.get("number"):
            etype = EntityType.ASN
            val = f"AS{obj['number']}"
        elif stype == "attack-pattern":
            etype = EntityType.ATTACK_PATTERN
            ext_refs = obj.get("external_references") or []
            tid = None
            for er in ext_refs:
                if isinstance(er, dict) and er.get("external_id"):
                    tid = str(er["external_id"]).strip()
                    break
            val = tid or (str(obj.get("name", "")).strip() or None)

        if etype and val:
            verdict = hygiene.evaluate(etype, val)
            ent = store.upsert_entity(
                entity_type=etype,
                value=val,
                tlp_level=inv.tlp_level,
                pivot_quality_score=verdict.pivot_quality_score,
                hygiene_status=verdict.action,
                hygiene_reason=verdict.reason,
                attributes={"source": "stix21_import", "stix_id": sid, "corroborated": True},
            )
            store.anchor_entity(inv.id, fact_node.id, ent.id, hop_depth=0)
            if sid:
                stix_id_to_entity[sid] = ent
            entities_imported += 1

    for obj in objs:
        if not isinstance(obj, dict) or str(obj.get("type", "")).lower() != "relationship":
            continue
        src = stix_id_to_entity.get(str(obj.get("source_ref", "")))
        tgt = stix_id_to_entity.get(str(obj.get("target_ref", "")))
        if not src or not tgt:
            continue
        raw_rel = str(obj.get("relationship_type", "associated-with")).lower().replace("-", "_")
        rtype = RelationshipType.ASSOCIATED_WITH
        for cand in RelationshipType:
            if cand.value == raw_rel:
                rtype = cand
                break
        store.add_relationship(
            source_entity_id=src.id,
            target_entity_id=tgt.id,
            rel_type=rtype,
            evidence_receipt_id=receipt.id,
            confidence=int(obj.get("confidence", 75) or 75),
            admiralty_grade="B2",
            campaign_note=str(obj.get("description", ""))[:200] or None,
            attributes={"via": "stix21_import"},
        )
        rels_imported += 1

    store.append_audit(
        event_type="stix21_imported",
        actor="worker:stix21_import",
        payload={"source_label": source_label, "entities": entities_imported, "relationships": rels_imported},
        investigation_id=inv.id,
    )
    return {"entities_imported": entities_imported, "relationships_imported": rels_imported}


def _entity_to_stix_object(ent: EntityRecord, marking_id: str) -> Any | None:
    if ent.entity_type == EntityType.IP:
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
        return stix2.AttackPattern(
            name=ent.canonical_value,
            external_references=[{"source_name": "mitre-attack", "external_id": ent.canonical_value}],
            object_marking_refs=[marking_id],
        )
    if ent.entity_type in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK):
        return stix2.Infrastructure(
            name=f"{ent.entity_type.value}:{ent.canonical_value[:18]}...",
            infrastructure_types=["exfiltration"],
            object_marking_refs=[marking_id],
        )
    if ent.entity_type == EntityType.MALWARE:
        return stix2.Malware(
            name=ent.canonical_value,
            is_family=True,
            object_marking_refs=[marking_id],
        )
    if ent.entity_type == EntityType.INTRUSION_SET:
        return stix2.IntrusionSet(
            name=ent.canonical_value,
            object_marking_refs=[marking_id],
        )
    return None


def export_attack_navigator_layer(store: DualGraphStore, investigation_id: str) -> str:
    """Export observed ATT&CK techniques as a MITRE ATT&CK Navigator v4.5 JSON layer."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = store.get_investigation_entities(inv.id)
    ttps = [e for e in entities if e.entity_type == EntityType.ATTACK_PATTERN]

    layer = {
        "name": f"Kermion — {inv.title}",
        "versions": {"attack": "18", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Evidence-backed ATT&CK layer for {inv.id} (TLP:{inv.tlp_level.value})",
        "techniques": [
            {
                "techniqueID": t.canonical_value,
                "color": "#e63946",
                "score": t.pivot_quality_score,
                "comment": f"Observed in Kermion investigation {inv.id}",
                "enabled": True,
            }
            for t in ttps
        ],
    }
    return json.dumps(layer, indent=2, ensure_ascii=False)


def export_detection_scaffolds(store: DualGraphStore, investigation_id: str) -> dict[str, str]:
    """Generate provenance-linked Sigma YAML + YARA-X rule scaffolds for clean verified observables."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = store.get_investigation_entities(inv.id)
    receipts = store.get_investigation_receipts(inv.id)

    def _is_confirmed_blockable(e: EntityRecord) -> bool:
        if e.hygiene_status != HygieneAction.ALLOW:
            return False
        attrs = e.attributes or {}
        if attrs.get("entity_disposition") == "hunting_lead" and not attrs.get("corroborated"):
            if int(attrs.get("vt_malicious", 0) or 0) == 0 and int(attrs.get("otx_pulse_count", 0) or 0) == 0:
                return False
        return True

    clean_domains = [e.canonical_value for e in entities if e.entity_type == EntityType.DOMAIN and _is_confirmed_blockable(e)]
    clean_ips = [e.canonical_value for e in entities if e.entity_type == EntityType.IP and _is_confirmed_blockable(e)]
    exfil_tokens = [e.canonical_value for e in entities if e.entity_type in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK)]
    ttps = [e.canonical_value.lower() for e in entities if e.entity_type == EntityType.ATTACK_PATTERN]
    receipt_refs = [f"{r.source_name}:{r.content_sha256[:12]}" for r in receipts[:8]]

    # 1. Sigma v2 DNS/Network Detection Scaffold
    sigma_lines = [
        f"title: Kermion Observed Campaign Infrastructure - {inv.title}",
        f"id: {inv.id}",
        "status: experimental",
        f"description: Provenance-backed detection for clean (hygiene-filtered) infrastructure from investigation {inv.id}.",
        "references:",
    ]
    for ref in receipt_refs or ["kermion:local"]:
        sigma_lines.append(f"    - 'receipt://{ref}'")
    sigma_lines.extend([
        "author: Kermion CTI Engine",
        "logsource:",
        "    category: dns_query",
        "detection:",
        "    selection_domains:",
        "        query|endswith:",
    ])
    for dom in clean_domains[:25] or ["example.invalid"]:
        sigma_lines.append(f"            - '{dom}'")
    sigma_lines.extend([
        "    condition: selection_domains",
        "falsepositives:",
        "    - Validate against local MISP Warninglists & corporate allowlists before alerting.",
        "level: high",
        "tags:",
        f"    - tlp.{inv.tlp_level.value.lower().replace('+', '_')}",
    ])
    for t in ttps:
        sigma_lines.append(f"    - attack.{t}")

    # 2. YARA-X Rule Scaffold
    safe_rule_name = re.sub(r"[^a-zA-Z0-9_]", "_", f"Kermion_{inv.title}")[:48]
    yara_strings: list[str] = []
    idx = 1
    for dom in clean_domains[:10]:
        yara_strings.append(f'        $dom_{idx} = "{dom}" ascii wide nocase')
        idx += 1
    for ip in clean_ips[:10]:
        yara_strings.append(f'        $ip_{idx} = "{ip}" ascii wide')
        idx += 1
    for tok in exfil_tokens[:5]:
        yara_strings.append(f'        $exfil_{idx} = "{tok}" ascii wide')
        idx += 1
    if not yara_strings:
        yara_strings.append('        $placeholder = "KERMION_NO_CLEAN_STRINGS" ascii')

    yara_rule = "\n".join([
        f"rule {safe_rule_name} {{",
        "    meta:",
        f'        description = "Provenance-backed YARA-X scaffold for {inv.title}"',
        f'        investigation_id = "{inv.id}"',
        f'        tlp = "{inv.tlp_level.value}"',
        f'        evidence_receipts = "{", ".join(receipt_refs)}"',
        "    strings:",
        *yara_strings,
        "    condition:",
        "        any of them",
        "}",
    ])

    return {
        "sigma_dns.yml": "\n".join(sigma_lines) + "\n",
        "campaign_hunt.yar": yara_rule + "\n",
    }
