"""Tests for offline self-verifying ZIP evidence bundles & tamper verifier."""

from __future__ import annotations

from pathlib import Path
import zipfile

from click.testing import CliRunner

from kermion.cli import main as cli_main
from kermion.engine import KermionEngine
from kermion.evidence_bundle import export_evidence_bundle_zip, verify_evidence_bundle_zip
from kermion.models import EntityType, TLPLevel
from kermion.storage import DualGraphStore


def _build_sample_store(db_path: Path) -> tuple[DualGraphStore, str]:
    store = DualGraphStore(db_path)
    engine = KermionEngine(store=store)
    inv = engine.start_investigation(
        title="Evidence Bundle Tamper Test",
        objective="Validate cryptographic evidence bundle export and verification.",
        seed_type=EntityType.DOMAIN,
        seed_value="login-portal.example",
        tlp_level=TLPLevel.GREEN,
    )
    engine.ingest_local_text(
        inv.id,
        "Observed C2 IP 45.133.1.90 communicating with login-portal.example over HTTPS and referencing CVE-2026-12345.",
        source_label="analyst_notes",
    )
    return store, inv.id


def test_evidence_bundle_export_and_verify_clean_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "bundle.db"
    store, inv_id = _build_sample_store(db_path)
    try:
        out_zip = tmp_path / "case_bundle.zip"
        exp = export_evidence_bundle_zip(store, inv_id, out_zip, write_sha256_sidecar=True)
        assert exp.zip_path.is_file()
        assert len(exp.archive_sha256) == 64
        assert exp.receipt_count >= 1
        assert (tmp_path / "case_bundle.zip.sha256").is_file()

        rep = verify_evidence_bundle_zip(out_zip, expected_archive_sha256=exp.archive_sha256)
        assert rep.ok is True
        assert rep.archive_sha256_status == "matched"
        assert rep.receipts_checked == exp.receipt_count
        assert rep.investigation_id == inv_id
        assert rep.tlp_level == "GREEN"
    finally:
        store.close()


def test_evidence_bundle_detects_single_byte_tamper_and_wrong_sha256(tmp_path: Path) -> None:
    db_path = tmp_path / "tamper.db"
    store, inv_id = _build_sample_store(db_path)
    try:
        orig_zip = tmp_path / "orig.zip"
        exp = export_evidence_bundle_zip(store, inv_id, orig_zip)

        # 1. Wrong independent archive SHA-256 fails
        bad_sha_rep = verify_evidence_bundle_zip(orig_zip, expected_archive_sha256="0" * 64)
        assert bad_sha_rep.ok is False
        assert bad_sha_rep.archive_sha256_status == "MISMATCHED"

        # 2. Tamper one byte inside report.md -> verifier catches SHA-256 mismatch
        tampered_zip = tmp_path / "tampered.zip"
        with zipfile.ZipFile(orig_zip, "r") as zin, zipfile.ZipFile(tampered_zip, "w") as zout:
            for info in zin.infolist():
                data = zin.read(info.filename)
                if info.filename == "report.md":
                    data = data + b" "
                zout.writestr(info, data)

        tamper_rep = verify_evidence_bundle_zip(tampered_zip)
        assert tamper_rep.ok is False
        assert any("report.md" in e and ("SHA-256 mismatch" in e or "Byte-length mismatch" in e) for e in tamper_rep.errors)

        # 3. Inject an unlisted stray file -> verifier catches unlisted file
        stray_zip = tmp_path / "stray.zip"
        with zipfile.ZipFile(orig_zip, "r") as zin, zipfile.ZipFile(stray_zip, "w") as zout:
            for info in zin.infolist():
                zout.writestr(info, zin.read(info.filename))
            zout.writestr("injected_evil.txt", b"surprise")

        stray_rep = verify_evidence_bundle_zip(stray_zip)
        assert stray_rep.ok is False
        assert any("Unlisted stray file" in e for e in stray_rep.errors)
    finally:
        store.close()


def test_evidence_bundle_blocks_path_traversal_and_zip_bomb(tmp_path: Path) -> None:
    evil_zip = tmp_path / "traversal.zip"
    with zipfile.ZipFile(evil_zip, "w") as zf:
        zf.writestr("../escape.txt", b"owned")
        zf.writestr("bundle_manifest.json", b"{}")

    rep = verify_evidence_bundle_zip(evil_zip)
    assert rep.ok is False
    assert any("Path traversal" in e for e in rep.errors)

    # Zip-bomb expanded-size cap test
    bomb_zip = tmp_path / "bomb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("report.md", b"A" * 200_000)
        zf.writestr("bundle_manifest.json", b"{}")
    bomb_rep = verify_evidence_bundle_zip(bomb_zip, max_expanded_bytes=10_000)
    assert bomb_rep.ok is False
    assert any("zip-bomb" in e.lower() or "exceeds" in e.lower() for e in bomb_rep.errors)


def test_cli_bundle_export_and_verify_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "cli_bundle.db"
    store, inv_id = _build_sample_store(db_path)
    store.close()

    out_zip = tmp_path / "cli_out.zip"
    runner = CliRunner()
    r1 = runner.invoke(cli_main, ["bundle-export", inv_id, "--db", str(db_path), "--out", str(out_zip)])
    assert r1.exit_code == 0, r1.output
    sha_line = [ln for ln in r1.output.splitlines() if ln.startswith("Archive SHA-256:")][0]
    digest = sha_line.split(":", 1)[1].strip()

    r2 = runner.invoke(cli_main, ["verify-bundle", str(out_zip), "--sha256", digest, "--json-out"])
    assert r2.exit_code == 0, r2.output
    assert '"ok": true' in r2.output
