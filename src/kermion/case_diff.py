"""Semantic Case Diffing ("Git Diff for Intelligence") & Living Profile Snapshots."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import EntityType, ExplorationNodeType, HygieneAction, utcnow_iso
from .storage import DualGraphStore


@dataclass
class CaseSnapshot:
    investigation_id: str
    title: str
    captured_at: str
    clean_entities: set[str]
    blocked_entities: set[str]
    ttps: set[str]
    cves: set[str]
    receipt_hashes: set[str]


@dataclass
class CaseDiffResult:
    from_label: str
    to_label: str
    added_entities: list[str] = field(default_factory=list)
    removed_entities: list[str] = field(default_factory=list)
    added_blocked_traps: list[str] = field(default_factory=list)
    added_ttps: list[str] = field(default_factory=list)
    added_cves: list[str] = field(default_factory=list)
    new_receipts_count: int = 0

    def has_changes(self) -> bool:
        return bool(
            self.added_entities
            or self.removed_entities
            or self.added_blocked_traps
            or self.added_ttps
            or self.added_cves
            or self.new_receipts_count
        )

    def to_markdown(self) -> str:
        lines = [
            f"## Intelligence Case Diff: `{self.from_label}` → `{self.to_label}`",
            f"* **Added Clean Entities (`+{len(self.added_entities)}`):** {', '.join(f'`{x}`' for x in self.added_entities) or 'none'}",
            f"* **Retired/Removed Entities (`-{len(self.removed_entities)}`):** {', '.join(f'`{x}`' for x in self.removed_entities) or 'none'}",
            f"* **New ATT&CK TTPs (`+{len(self.added_ttps)}`):** {', '.join(f'`{x}`' for x in self.added_ttps) or 'none'}",
            f"* **New CVEs (`+{len(self.added_cves)}`):** {', '.join(f'`{x}`' for x in self.added_cves) or 'none'}",
            f"* **New Pivot Hygiene Blocks (`+{len(self.added_blocked_traps)}`):** {', '.join(f'`{x}`' for x in self.added_blocked_traps) or 'none'}",
            f"* **New Immutable SHA-256 Receipts:** `+{self.new_receipts_count}`",
        ]
        return "\n".join(lines) + "\n"


def capture_case_snapshot(store: DualGraphStore, investigation_id: str) -> CaseSnapshot:
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")
    entities = store.get_investigation_entities(inv.id)
    receipts = store.get_investigation_receipts(inv.id)

    clean = {f"{e.entity_type.value}:{e.canonical_value}" for e in entities if e.hygiene_status == HygieneAction.ALLOW}
    blocked = {f"{e.entity_type.value}:{e.canonical_value}" for e in entities if e.hygiene_status != HygieneAction.ALLOW}
    ttps = {e.canonical_value for e in entities if e.entity_type == EntityType.ATTACK_PATTERN}
    cves = {e.canonical_value for e in entities if e.entity_type == EntityType.CVE}
    rhashes = {r.content_sha256 for r in receipts}

    return CaseSnapshot(
        investigation_id=inv.id,
        title=inv.title,
        captured_at=utcnow_iso(),
        clean_entities=clean,
        blocked_entities=blocked,
        ttps=ttps,
        cves=cves,
        receipt_hashes=rhashes,
    )


def diff_snapshots(before: CaseSnapshot, after: CaseSnapshot) -> CaseDiffResult:
    return CaseDiffResult(
        from_label=f"{before.title} @ {before.captured_at[:19]}",
        to_label=f"{after.title} @ {after.captured_at[:19]}",
        added_entities=sorted(after.clean_entities - before.clean_entities),
        removed_entities=sorted(before.clean_entities - after.clean_entities),
        added_blocked_traps=sorted(after.blocked_entities - before.blocked_entities),
        added_ttps=sorted(after.ttps - before.ttps),
        added_cves=sorted(after.cves - before.cves),
        new_receipts_count=len(after.receipt_hashes - before.receipt_hashes),
    )
