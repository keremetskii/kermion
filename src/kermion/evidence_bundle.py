"""Offline Self-Verifying ZIP Evidence Bundle Exporter & Tamper Verifier.

Inspired by ARTEX's evidence-bundle verification contract:
- Exports an air-gapped, self-contained ZIP archive containing:
  - `report.md` (ICD 203 anti-slop Markdown brief)
  - `report_interactive.html` (air-gapped interactive dossier)
  - `bundle_stix21.json` (OASIS STIX 2.1 bundle)
  - `audit_ledger.json` (investigation hash-chained audit slice)
  - `evidence/<receipt_id>/payload.json` (canonical bytes matching `EvidenceReceipt.content_sha256`)
  - `evidence/<receipt_id>/manifest.json` (source reliability, TLP, taint/PI flags, SHA-256)
  - `bundle_manifest.json` (SHA-256 + byte length for every file in the archive)
- Verifies any bundle strictly in-place (never extracts to disk!), enforcing archive-safety
  guards against zip bombs, duplicate entries, symlinks, and path traversal, checking every
  manifest digest, every receipt payload SHA-256, and an optional independent `--sha256`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import stat
from typing import Any
import zipfile

from .ach import ACHEvaluation
from .exporters import export_stix21_bundle
from .models import utcnow_iso
from .reporting import MicroSlotReportGenerator, compile_factsheet_from_store, get_builtin_profile
from .reporting.generator import load_persisted_report_sections
from .reporting.html_report import render_interactive_html_report
from .storage import DualGraphStore


BUNDLE_SCHEMA_VERSION = "kermion.evidence_bundle.v1"
DEFAULT_MAX_ARCHIVE_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 5000
DEFAULT_MAX_EXPANDED_BYTES = 512 * 1024 * 1024


@dataclass
class BundleExportResult:
    zip_path: Path
    archive_sha256: str
    total_bytes: int
    entry_count: int
    receipt_count: int
    investigation_id: str


@dataclass
class BundleVerificationReport:
    ok: bool
    zip_path: str
    archive_sha256: str
    archive_sha256_status: str  # "matched" | "MISMATCHED" | "absent"
    entries_checked: int = 0
    receipts_checked: int = 0
    investigation_id: str | None = None
    tlp_level: str | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "zip_path": self.zip_path,
            "archive_sha256": self.archive_sha256,
            "archive_sha256_status": self.archive_sha256_status,
            "entries_checked": self.entries_checked,
            "receipts_checked": self.receipts_checked,
            "investigation_id": self.investigation_id,
            "tlp_level": self.tlp_level,
            "errors": self.errors,
            "warnings": self.warnings,
        }

    def to_markdown(self) -> str:
        verdict = "VERIFIED (INTACT)" if self.ok else "FAILED (TAMPERED OR INVALID)"
        lines = [
            f"# Kermion Evidence Bundle Verification: {verdict}",
            "",
            f"- **Archive:** `{self.zip_path}`",
            f"- **Archive SHA-256:** `{self.archive_sha256}` (independent digest: **{self.archive_sha256_status}**)",
            f"- **Investigation:** `{self.investigation_id or 'unknown'}` | **TLP:** `{self.tlp_level or 'unknown'}`",
            f"- **Verified Members:** `{self.entries_checked}` | **Verified Receipts:** `{self.receipts_checked}`",
        ]
        if self.errors:
            lines.append("")
            lines.append("## Integrity Errors")
            for err in self.errors:
                lines.append(f"- [FAIL] {err}")
        if self.warnings:
            lines.append("")
            lines.append("## Warnings")
            for w in self.warnings:
                lines.append(f"- [WARN] {w}")
        return "\n".join(lines) + "\n"


def _canonical_bytes(payload: Any) -> bytes:
    return json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _pretty_json_bytes(payload: Any) -> bytes:
    return (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _safe_receipt_dir_name(receipt_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", receipt_id).strip("._")
    return cleaned or "receipt"


def _validate_member_path(name: str) -> str | None:
    if not name:
        return "Empty ZIP member path."
    if name.startswith("/") or name.startswith("\\"):
        return f"Absolute path disallowed in archive: '{name}'."
    if "\\" in name:
        return f"Backslash path separator disallowed in archive: '{name}'."
    if re.match(r"^[A-Za-z]:", name):
        return f"Drive-letter path disallowed in archive: '{name}'."
    parts = name.split("/")
    if any(p in ("..", "") for p in parts):
        return f"Path traversal or empty segment disallowed in archive: '{name}'."
    return None


def _read_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    remaining_budget: int,
) -> tuple[bytes | None, str | None]:
    chunks: list[bytes] = []
    read_total = 0
    with zf.open(info, "r") as stream:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            read_total += len(chunk)
            if read_total > remaining_budget:
                return None, f"Expanded archive size exceeded safety limit while reading '{info.filename}'."
            chunks.append(chunk)
    return b"".join(chunks), None


def export_evidence_bundle_zip(
    store: DualGraphStore,
    investigation_id: str,
    out_zip: str | Path,
    *,
    ach: ACHEvaluation | None = None,
    style_id: str = "campaign_attribution",
    write_sha256_sidecar: bool = False,
    telemetry_summary: dict[str, Any] | None = None,
    custom_sections: dict[str, str] | None = None,
) -> BundleExportResult:
    """Export a self-verifying ZIP evidence bundle for an investigation."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation '{investigation_id}' not found.")

    profile = get_builtin_profile(style_id)
    overlaps = store.find_silent_overlaps(inv.id)
    fs = compile_factsheet_from_store(store, inv.id, ach=ach, overlaps=overlaps)
    merged_sections = {**load_persisted_report_sections(store, inv.id), **(custom_sections or {})}
    generated = MicroSlotReportGenerator().generate(fs, profile, custom_sections=merged_sections or None)
    html_str = render_interactive_html_report(store, inv.id, report=generated, ach=ach, profile=profile)
    stix_bundle = export_stix21_bundle(store, inv.id)

    receipts = store.get_investigation_receipts(inv.id)
    retracted_receipts = store.get_retracted_receipts(inv.id)
    entities = store.get_investigation_entities(inv.id)
    relationships = store.get_investigation_relationships(inv.id)
    chain_ok, chain_total, chain_msg = store.verify_audit_chain()

    audit_rows = store.conn.execute(
        "SELECT seq, investigation_id, event_type, actor, payload_json, prev_hash, entry_hash, recorded_at "
        "FROM audit_ledger WHERE investigation_id = ? ORDER BY seq ASC",
        (inv.id,),
    ).fetchall()
    audit_payload = {
        "investigation_id": inv.id,
        "global_chain_verified": chain_ok,
        "global_chain_entries": chain_total,
        "global_chain_message": chain_msg,
        "investigation_entries": [
            {
                "seq": r["seq"],
                "event_type": r["event_type"],
                "actor": r["actor"],
                "payload": json.loads(r["payload_json"]),
                "prev_hash": r["prev_hash"],
                "entry_hash": r["entry_hash"],
                "recorded_at": r["recorded_at"],
            }
            for r in audit_rows
        ],
    }

    members: dict[str, bytes] = {
        "report.md": generated.markdown.encode("utf-8"),
        "report_interactive.html": html_str.encode("utf-8"),
        "bundle_stix21.json": _pretty_json_bytes(stix_bundle),
        "audit_ledger.json": _pretty_json_bytes(audit_payload),
    }
    if telemetry_summary is not None:
        members["llm_telemetry.json"] = _pretty_json_bytes(telemetry_summary)

    for rec in receipts:
        rdir = _safe_receipt_dir_name(rec.id)
        payload_path = f"evidence/{rdir}/payload.json"
        manifest_path = f"evidence/{rdir}/manifest.json"
        payload_bytes = _canonical_bytes(rec.raw_payload)
        rec_manifest = {
            "receipt_id": rec.id,
            "investigation_id": rec.investigation_id,
            "source_name": rec.source_name,
            "source_reliability": rec.source_reliability,
            "root_origin_id": rec.root_origin_id,
            "query_ref": rec.query_ref,
            "tlp_level": rec.tlp_level.value,
            "tainted_untrusted": rec.tainted_untrusted,
            "prompt_injection_hit": rec.prompt_injection_hit,
            "collected_at": rec.collected_at,
            "content_sha256": rec.content_sha256,
            "payload_file": payload_path,
            "payload_bytes": len(payload_bytes),
        }
        members[payload_path] = payload_bytes
        members[manifest_path] = _pretty_json_bytes(rec_manifest)

    manifest_entries = [
        {
            "path": rel_path,
            "bytes": len(data),
            "sha256": _sha256_hex(data),
        }
        for rel_path, data in sorted(members.items())
    ]

    bundle_manifest = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "investigation_id": inv.id,
        "title": inv.title,
        "objective": inv.objective,
        "seed_type": inv.seed_type.value,
        "seed_value": inv.seed_value,
        "tlp_level": inv.tlp_level.value,
        "pap_mode": inv.pap_mode.value,
        "created_at_utc": utcnow_iso(),
        "receipt_count": len(receipts),
        "retracted_receipt_count": len(retracted_receipts),
        "retracted_receipts": retracted_receipts,
        "entity_count": len(entities),
        "relationship_count": len(relationships),
        "audit_chain_verified": chain_ok,
        "entries": manifest_entries,
    }
    members["bundle_manifest.json"] = _pretty_json_bytes(bundle_manifest)

    out_path = Path(out_zip)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for rel_path in sorted(members.keys()):
            zi = zipfile.ZipInfo(filename=rel_path, date_time=(2026, 1, 1, 0, 0, 0))
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o100644 << 16
            zf.writestr(zi, members[rel_path])

    raw_zip = out_path.read_bytes()
    archive_sha256 = _sha256_hex(raw_zip)
    if write_sha256_sidecar:
        sidecar = out_path.with_suffix(out_path.suffix + ".sha256")
        sidecar.write_text(f"{archive_sha256}  {out_path.name}\n", encoding="utf-8")

    return BundleExportResult(
        zip_path=out_path,
        archive_sha256=archive_sha256,
        total_bytes=len(raw_zip),
        entry_count=len(manifest_entries),
        receipt_count=len(receipts),
        investigation_id=inv.id,
    )


def verify_evidence_bundle_zip(
    zip_path: str | Path,
    *,
    expected_archive_sha256: str | None = None,
    max_archive_bytes: int = DEFAULT_MAX_ARCHIVE_BYTES,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_expanded_bytes: int = DEFAULT_MAX_EXPANDED_BYTES,
) -> BundleVerificationReport:
    """Verify a Kermion ZIP evidence bundle strictly in-place without extraction."""
    p = Path(zip_path)
    if not p.is_file():
        return BundleVerificationReport(
            ok=False,
            zip_path=str(p),
            archive_sha256="",
            archive_sha256_status="absent",
            errors=[f"Archive file does not exist: '{p}'."],
        )

    size = p.stat().st_size
    if size > max_archive_bytes:
        return BundleVerificationReport(
            ok=False,
            zip_path=str(p),
            archive_sha256="",
            archive_sha256_status="absent",
            errors=[f"Archive size {size} bytes exceeds safety cap ({max_archive_bytes} bytes)."],
        )

    actual_archive_sha = _sha256_hex(p.read_bytes())
    errors: list[str] = []
    warnings: list[str] = []

    if expected_archive_sha256:
        exp_norm = expected_archive_sha256.strip().lower()
        if actual_archive_sha == exp_norm:
            sha_status = "matched"
        else:
            sha_status = "MISMATCHED"
            errors.append(
                f"Independent archive SHA-256 mismatch: expected {exp_norm}, got {actual_archive_sha}."
            )
    else:
        sha_status = "absent"
        warnings.append(
            "No independent --sha256 digest provided; manifest self-consistency checked, "
            "but archive replacement cannot be detected without an out-of-band digest."
        )

    try:
        zf = zipfile.ZipFile(p, "r")
    except zipfile.BadZipFile as exc:
        errors.append(f"Corrupt or non-ZIP file: {exc}")
        return BundleVerificationReport(
            ok=False,
            zip_path=str(p),
            archive_sha256=actual_archive_sha,
            archive_sha256_status=sha_status,
            errors=errors,
            warnings=warnings,
        )

    with zf:
        infos = zf.infolist()
        if len(infos) > max_entries:
            errors.append(f"Archive entry count {len(infos)} exceeds safety limit ({max_entries}).")
            return BundleVerificationReport(
                ok=False,
                zip_path=str(p),
                archive_sha256=actual_archive_sha,
                archive_sha256_status=sha_status,
                errors=errors,
                warnings=warnings,
            )

        info_by_name: dict[str, zipfile.ZipInfo] = {}
        declared_expanded = 0
        for info in infos:
            if info.is_dir():
                continue
            path_err = _validate_member_path(info.filename)
            if path_err:
                errors.append(path_err)
                continue
            mode = info.external_attr >> 16
            if stat.S_ISLNK(mode):
                errors.append(f"Symlink entry disallowed in archive: '{info.filename}'.")
                continue
            if info.filename in info_by_name:
                errors.append(f"Duplicate ZIP member detected: '{info.filename}'.")
                continue
            declared_expanded += info.file_size
            info_by_name[info.filename] = info

        if declared_expanded > max_expanded_bytes:
            errors.append(
                f"Declared expanded size ({declared_expanded} bytes) exceeds zip-bomb limit ({max_expanded_bytes} bytes)."
            )
            return BundleVerificationReport(
                ok=False,
                zip_path=str(p),
                archive_sha256=actual_archive_sha,
                archive_sha256_status=sha_status,
                errors=errors,
                warnings=warnings,
            )

        if "bundle_manifest.json" not in info_by_name:
            errors.append("Missing required 'bundle_manifest.json' in evidence bundle.")
            return BundleVerificationReport(
                ok=False,
                zip_path=str(p),
                archive_sha256=actual_archive_sha,
                archive_sha256_status=sha_status,
                errors=errors,
                warnings=warnings,
            )

        remaining_budget = max_expanded_bytes
        manifest_bytes, read_err = _read_member_bounded(zf, info_by_name["bundle_manifest.json"], remaining_budget)
        if read_err or manifest_bytes is None:
            errors.append(read_err or "Failed to read bundle_manifest.json.")
            return BundleVerificationReport(
                ok=False,
                zip_path=str(p),
                archive_sha256=actual_archive_sha,
                archive_sha256_status=sha_status,
                errors=errors,
                warnings=warnings,
            )
        remaining_budget -= len(manifest_bytes)

        try:
            manifest = json.loads(manifest_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            errors.append(f"Invalid JSON in bundle_manifest.json: {exc}")
            return BundleVerificationReport(
                ok=False,
                zip_path=str(p),
                archive_sha256=actual_archive_sha,
                archive_sha256_status=sha_status,
                errors=errors,
                warnings=warnings,
            )

        if manifest.get("schema_version") != BUNDLE_SCHEMA_VERSION:
            errors.append(
                f"Unsupported manifest schema_version '{manifest.get('schema_version')}' "
                f"(expected '{BUNDLE_SCHEMA_VERSION}')."
            )

        entries = manifest.get("entries")
        if not isinstance(entries, list):
            errors.append("bundle_manifest.json missing 'entries' list.")
            entries = []

        listed_paths: set[str] = set()
        member_data_cache: dict[str, bytes] = {}
        entries_checked = 0

        for entry in entries:
            if not isinstance(entry, dict) or "path" not in entry or "sha256" not in entry:
                errors.append("Malformed entry inside bundle_manifest.json.")
                continue
            rel = str(entry["path"])
            listed_paths.add(rel)
            if rel not in info_by_name:
                errors.append(f"Manifest entry missing from archive: '{rel}'.")
                continue
            data, rerr = _read_member_bounded(zf, info_by_name[rel], remaining_budget)
            if rerr or data is None:
                errors.append(rerr or f"Unable to read '{rel}'.")
                break
            remaining_budget -= len(data)
            expected_bytes = int(entry.get("bytes", -1))
            if expected_bytes >= 0 and len(data) != expected_bytes:
                errors.append(f"Byte-length mismatch for '{rel}': expected {expected_bytes}, got {len(data)}.")
            actual_digest = _sha256_hex(data)
            if actual_digest != str(entry["sha256"]).lower():
                errors.append(
                    f"SHA-256 mismatch for '{rel}': expected {entry['sha256']}, got {actual_digest}."
                )
            member_data_cache[rel] = data
            entries_checked += 1

        # Catch stealth/unlisted files injected into the ZIP outside bundle_manifest.json
        extra_files = sorted(set(info_by_name.keys()) - listed_paths - {"bundle_manifest.json"})
        for extra in extra_files:
            errors.append(f"Unlisted stray file present in archive (not covered by manifest): '{extra}'.")

        # Verify every receipt manifest against its canonical payload.json SHA-256
        receipts_checked = 0
        for rel_path, raw_bytes in sorted(member_data_cache.items()):
            if rel_path.startswith("evidence/") and rel_path.endswith("/manifest.json"):
                receipts_checked += 1
                try:
                    rm = json.loads(raw_bytes.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    errors.append(f"Invalid receipt manifest '{rel_path}': {exc}")
                    continue
                payload_rel = str(rm.get("payload_file", ""))
                if payload_rel not in member_data_cache:
                    errors.append(f"Receipt manifest '{rel_path}' references missing payload '{payload_rel}'.")
                    continue
                p_bytes = member_data_cache[payload_rel]
                p_sha = _sha256_hex(p_bytes)
                claimed_sha = str(rm.get("content_sha256", "")).lower()
                if p_sha != claimed_sha:
                    errors.append(
                        f"Receipt '{rm.get('receipt_id')}' payload SHA-256 tamper detected: "
                        f"manifest claims {claimed_sha}, payload hashes to {p_sha}."
                    )

        return BundleVerificationReport(
            ok=len(errors) == 0,
            zip_path=str(p),
            archive_sha256=actual_archive_sha,
            archive_sha256_status=sha_status,
            entries_checked=entries_checked,
            receipts_checked=receipts_checked,
            investigation_id=str(manifest.get("investigation_id", "")) or None,
            tlp_level=str(manifest.get("tlp_level", "")) or None,
            errors=errors,
            warnings=warnings,
        )
