"""Zero-latency offline CTI Knowledge Pack with SHA-256 provenance verification.

Provides deterministic, air-gap-safe lookup across embedded snapshots of:
  - MITRE ATT&CK Enterprise v18 (`attack`)
  - MITRE ATLAS AI Threat Landscape (`atlas`)
  - Google DeepMind Frontier Safety Framework (`fsf`)
  - MITRE CWE High-Impact Weaknesses (`cwe`)

Every bundled pack file is integrity-pinned in `data/sources.json` via SHA-256.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
from typing import Any


DATA_DIR = Path(__file__).resolve().parent / "data"
TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,}")


@dataclass(frozen=True)
class KnowledgeEntry:
    id: str
    source: str  # attack | atlas | fsf | cwe
    title: str
    category: str
    summary: str
    detection_hints: tuple[str, ...] = ()
    mitigations: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "title": self.title,
            "category": self.category,
            "summary": self.summary,
            "detection_hints": list(self.detection_hints),
            "mitigations": list(self.mitigations),
            "references": list(self.references),
            "tags": list(self.tags),
        }


@dataclass(frozen=True)
class KnowledgeHit:
    entry: KnowledgeEntry
    score: float
    matched_terms: tuple[str, ...] = field(default_factory=tuple)

    def to_dict(self) -> dict[str, Any]:
        return {
            "score": round(self.score, 3),
            "matched_terms": list(self.matched_terms),
            **self.entry.to_dict(),
        }


class KnowledgePack:
    """Offline, zero-network CTI reference engine (0ms lookup, air-gap & TLP:RED safe)."""

    def __init__(self, data_dir: str | Path | None = None) -> None:
        self.data_dir = Path(data_dir) if data_dir is not None else DATA_DIR
        self._sources_manifest: dict[str, Any] = {}
        self._entries: list[KnowledgeEntry] = []
        self._by_id: dict[str, KnowledgeEntry] = {}
        self._load()

    def _load(self) -> None:
        sources_path = self.data_dir / "sources.json"
        if not sources_path.is_file():
            raise FileNotFoundError(f"Knowledge pack provenance file missing: '{sources_path}'.")
        self._sources_manifest = json.loads(sources_path.read_text(encoding="utf-8"))
        for pack_meta in self._sources_manifest.get("packs", []):
            src_id = str(pack_meta["source"])
            pack_file = self.data_dir / str(pack_meta["file"])
            raw_items = json.loads(pack_file.read_text(encoding="utf-8"))
            for item in raw_items:
                ent = KnowledgeEntry(
                    id=str(item["id"]),
                    source=src_id,
                    title=str(item["title"]),
                    category=str(item.get("category", "")),
                    summary=str(item["summary"]),
                    detection_hints=tuple(str(x) for x in item.get("detection_hints", [])),
                    mitigations=tuple(str(x) for x in item.get("mitigations", [])),
                    references=tuple(str(x) for x in item.get("references", [])),
                    tags=tuple(str(x) for x in item.get("tags", [])),
                )
                self._entries.append(ent)
                self._by_id[ent.id.upper()] = ent

    def verify_integrity(self) -> tuple[bool, list[str]]:
        """Verify SHA-256 of every bundled knowledge file against `sources.json`."""
        errors: list[str] = []
        packs = self._sources_manifest.get("packs", [])
        if not packs:
            return False, ["sources.json defines zero knowledge packs."]
        for pack_meta in packs:
            fname = str(pack_meta.get("file", ""))
            expected = str(pack_meta.get("sha256", "")).lower()
            fpath = self.data_dir / fname
            if not fpath.is_file():
                errors.append(f"Missing knowledge pack file: '{fname}'.")
                continue
            actual = hashlib.sha256(fpath.read_bytes()).hexdigest()
            if actual != expected:
                errors.append(
                    f"Knowledge pack SHA-256 mismatch for '{fname}': expected {expected}, got {actual}."
                )
        return len(errors) == 0, errors

    def get(self, entry_id: str) -> KnowledgeEntry | None:
        return self._by_id.get(entry_id.strip().upper())

    def stats(self) -> dict[str, Any]:
        counts: dict[str, int] = {}
        for e in self._entries:
            counts[e.source] = counts.get(e.source, 0) + 1
        ok, errs = self.verify_integrity()
        return {
            "total_entries": len(self._entries),
            "by_source": counts,
            "integrity_verified": ok,
            "integrity_errors": errs,
            "sources": self._sources_manifest.get("packs", []),
        }

    def lookup(
        self,
        query: str,
        *,
        source: str | None = None,
        limit: int = 8,
    ) -> list[KnowledgeHit]:
        """Deterministic exact-ID + weighted keyword lookup across bundled offline packs."""
        q_clean = (query or "").strip()
        if not q_clean:
            return []
        src_filter = source.strip().lower() if source else None
        q_upper = q_clean.upper()
        q_lower = q_clean.lower()
        q_tokens = list(dict.fromkeys(TOKEN_RE.findall(q_lower)))

        hits: list[KnowledgeHit] = []
        for ent in self._entries:
            if src_filter and ent.source != src_filter:
                continue

            score = 0.0
            matched: list[str] = []
            id_up = ent.id.upper()
            title_low = ent.title.lower()
            cat_low = ent.category.lower()
            summary_low = ent.summary.lower()
            tags_low = " ".join(t.lower() for t in ent.tags)
            hints_low = " ".join(h.lower() for h in ent.detection_hints)
            mits_low = " ".join(m.lower() for m in ent.mitigations)

            # Exact or prefix ID match dominates
            if q_upper == id_up:
                score += 100.0
                matched.append(ent.id)
            elif id_up.startswith(q_upper) or q_upper in id_up:
                score += 45.0
                matched.append(ent.id)

            # Exact phrase in title or summary
            if len(q_lower) >= 3 and q_lower in title_low:
                score += 30.0
                matched.append(q_lower)
            elif len(q_lower) >= 4 and q_lower in summary_low:
                score += 14.0
                matched.append(q_lower)

            for tok in q_tokens:
                tok_hit = False
                if tok == id_up.lower():
                    score += 50.0
                    tok_hit = True
                if tok in title_low:
                    score += 12.0
                    tok_hit = True
                if tok in tags_low:
                    score += 9.0
                    tok_hit = True
                if tok in cat_low:
                    score += 6.0
                    tok_hit = True
                if tok in summary_low:
                    score += 4.0
                    tok_hit = True
                if tok in hints_low or tok in mits_low:
                    score += 2.5
                    tok_hit = True
                if tok_hit and tok not in matched:
                    matched.append(tok)

            if score > 0:
                hits.append(KnowledgeHit(entry=ent, score=score, matched_terms=tuple(matched[:8])))

        hits.sort(key=lambda h: (-h.score, h.entry.source, h.entry.id))
        return hits[: max(1, limit)]
