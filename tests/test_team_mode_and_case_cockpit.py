"""Sprint 21 (v0.8.0 — Goal 5A / CF-093): Multi-Analyst Team Mode & Interactive Case Cockpit Tests."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from kermion.models import EntityType, TLPLevel
from kermion.sidecar import SidecarInvestigationKernel
from kermion.storage import DualGraphStore
from kermion.web.app import create_app


def test_sqlite_wal_multi_analyst_concurrent_writes_preserve_sha256_audit_chain(tmp_path: Path) -> None:
    """Concurrent multi-analyst threads writing to SQLite WAL must maintain a 100% intact SHA-256 chain."""
    db_path = tmp_path / "team_wal.db"
    store = DualGraphStore(db_path)
    try:
        journal = store.conn.execute("PRAGMA journal_mode;").fetchone()[0]
        assert str(journal).lower() == "wal"

        inv = store.create_investigation(
            title="Shared Team Incident",
            objective="Verify concurrent hash-chained audit writes",
            seed_type=EntityType.IP,
            seed_value="45.133.1.90",
            tlp_level=TLPLevel.AMBER,
        )
        ent = store.upsert_entity(EntityType.IP, "45.133.1.90", tlp_level=TLPLevel.AMBER)

        analysts = ["alice@soc", "bob@cti", "carol@ir", "dave@dfir", "eve@hunt", "frank@triage"]

        def _worker(idx: int) -> list[str]:
            actor = analysts[idx]
            hashes: list[str] = []
            for step in range(8):
                h = store.append_audit(
                    event_type="team_analyst_action",
                    actor=actor,
                    payload={"step": step, "worker": idx},
                    investigation_id=inv.id,
                )
                hashes.append(h)
                if step % 4 == 0:
                    store.record_entity_sighting(
                        entity_id=ent.id,
                        sighting_type="positive",
                        source_name=actor,
                        investigation_id=inv.id,
                        confidence=85,
                        note=f"Concurrent sighting {step}",
                    )
            return hashes

        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(_worker, range(6)))

        all_hashes = [h for sub in results for h in sub]
        assert len(set(all_hashes)) == 48

        ok, total, msg = store.verify_audit_chain()
        assert ok is True, msg
        # 1 investigation_created + 48 direct audits + 12 sighting audits = 61
        assert total == 61

        recent = store.list_audit_entries(investigation_id=inv.id, limit=100)
        assert len(recent) == 61
        actors_seen = {entry["actor"] for entry in recent}
        for analyst in analysts:
            assert analyst in actors_seen
    finally:
        store.close()


def test_case_cockpit_full_interactive_workflow_and_attribution(tmp_path: Path) -> None:
    """End-to-end Cockpit test: Retract, Dreamer Approve, ACH Flip-Test, Decay FP, Exports & Audit."""
    token = "cockpit-secret-token-2026"
    app = create_app(db_path=tmp_path / "cockpit.db", setup_token=token, enable_live_connectors=False)
    client = app.test_client()
    store: DualGraphStore = app.extensions["kermion_store"]
    sidecar: SidecarInvestigationKernel = app.extensions["kermion_sidecar"]

    try:
        # 1. Health reports Team Mode & SQLite WAL backend
        h = client.get("/api/health").get_json()
        assert h["status"] == "ok"
        assert h["team_mode"] is True
        assert h["storage_backend"] == "sqlite_wal"
        assert h["audit_chain_verified"] is True

        # 2. Seed a rich investigation via Sidecar so we have receipts, entities, and competing facts
        opened = sidecar.open_investigation(
            title="Cockpit Case — Cobalt Beacon",
            objective="Validate team cockpit triage actions",
            seed_value="45.133.1.77",
            seed_type="ip",
            tlp_level=TLPLevel.AMBER,
        )
        inv_id = opened["investigation_id"]
        rec1 = sidecar.record_evidence(
            investigation_id=inv_id,
            source_name="splunk_siem",
            provider_family="splunk",
            admiralty_reliability="A",
            network_zone="internal",
            facts=[
                "Internal host 10.22.4.18 (victim-srv.corp.local) beaconed to C2 IP 45.133.1.77 and domain c2-update-core.example.",
                "Malware payload matched Cobalt Strike HTTPS malleable profile.",
            ],
            entities=[
                {"type": "ip", "value": "45.133.1.77"},
                {"type": "domain", "value": "c2-update-core.example"},
            ],
            sensitive_tokens=["victim-srv.corp.local", "10.22.4.18"],
        )
        rec2 = sidecar.record_evidence(
            investigation_id=inv_id,
            source_name="noisy_osint_feed",
            provider_family="osint_feed",
            admiralty_reliability="D",
            network_zone="external",
            facts=["Unverified forum post claimed 45.133.1.77 also targeted banking sector."],
            entities=[{"type": "ip", "value": "45.133.1.77"}],
        )

        # 3. Unauthenticated Cockpit endpoints MUST fail closed with 401
        assert client.get(f"/api/investigations/{inv_id}/ach").status_code == 401
        assert client.get(f"/api/investigations/{inv_id}/decay").status_code == 401
        assert client.post(f"/api/investigations/{inv_id}/dreamer/reflect").status_code == 401
        assert client.post(f"/api/investigations/{inv_id}/receipts/{rec2['receipt_id']}/retract", json={"reason": "fp"}).status_code == 401

        hdr_alice = {"X-Kermion-Token": token, "X-Kermion-Analyst": "alice@cti"}
        hdr_bob = {"X-Kermion-Token": token, "X-Kermion-Analyst": "bob@ir"}
        hdr_carol = {"X-Kermion-Token": token, "X-Kermion-Analyst": "carol@soc"}

        # 4. ACH Flip-Test endpoint
        r_ach = client.get(f"/api/investigations/{inv_id}/ach", headers=hdr_alice)
        assert r_ach.status_code == 200
        ach_data = r_ach.get_json()
        assert len(ach_data["ranked_hypotheses"]) >= 3
        assert ach_data["confidence_cap"] in ("Low", "Moderate", "High")
        assert isinstance(ach_data["linchpins"], list)
        assert isinstance(ach_data["top_gaps"], list)

        # 5. Tool-Free Dreamer Reflect + 1-Click Analyst Approval materializing CLAIM node
        r_ref = client.post(f"/api/investigations/{inv_id}/dreamer/reflect", json={"max_proposals": 4}, headers=hdr_bob)
        assert r_ref.status_code == 201
        batch = r_ref.get_json()
        assert batch["origin"] == "dreamer"
        assert batch["proposal_count"] >= 1

        target_prop = batch["proposals"][0]["proposal_id"]
        r_dec = client.post(
            f"/api/investigations/{inv_id}/dreamer/decision",
            json={"batch_id": batch["batch_id"], "proposal_id": target_prop, "status": "promoted"},
            headers=hdr_bob,
        )
        assert r_dec.status_code == 200
        dec = r_dec.get_json()
        assert dec["status"] == "promoted"
        assert dec["reviewed_by"] == "bob@ir"
        assert dec["materialized_claim"] is True

        r_graph = client.get(f"/api/investigations/{inv_id}/graph", headers=hdr_bob).get_json()
        claim_nodes = [n for n in r_graph["exploration_graph"]["nodes"] if n["type"] == "claim"]
        assert any(n["content"].get("promoted_by") == "bob@ir" for n in claim_nodes)

        # 6. 1-Click Retract Receipt (non-monotonic belief revision)
        r_ret_bad = client.post(
            f"/api/investigations/{inv_id}/receipts/{rec2['receipt_id']}/retract",
            json={"reason": ""},
            headers=hdr_alice,
        )
        assert r_ret_bad.status_code == 400

        r_ret = client.post(
            f"/api/investigations/{inv_id}/receipts/{rec2['receipt_id']}/retract",
            json={"reason": "Forum rumor refuted by internal telemetry"},
            headers=hdr_alice,
        )
        assert r_ret.status_code == 200
        ret_data = r_ret.get_json()
        assert ret_data["retracted_receipt"]["retracted_by"] == "alice@cti"
        assert ret_data["facts_after"] < ret_data["facts_before"]

        # 7. IOC Decay Watchlist + 1-Click False-Positive Sighting immediately revokes IOC!
        r_dec_wl = client.get(f"/api/investigations/{inv_id}/decay", headers=hdr_carol)
        assert r_dec_wl.status_code == 200
        wl = r_dec_wl.get_json()
        assert len(wl["items"]) >= 1

        r_sight = client.post(
            f"/api/investigations/{inv_id}/sightings",
            json={
                "entity_type": "domain",
                "value": "c2-update-core.example",
                "sighting_type": "false_positive",
                "confidence": 95,
                "note": "Verified benign partner telemetry domain",
            },
            headers=hdr_carol,
        )
        assert r_sight.status_code == 201
        sight_data = r_sight.get_json()
        assert sight_data["sighting"]["source_name"] == "carol@soc"
        assert sight_data["updated_decay"]["status"] == "revoked_fp"
        assert sight_data["updated_decay"]["decay_score"] == 0.0

        # 8. 1-Click Exports: Verified ZIP Bundle, Detection PR, and NIS2 24h Sanitized Redaction
        r_zip = client.post(f"/api/investigations/{inv_id}/export-bundle", json={"kind": "evidence_zip"}, headers=hdr_alice)
        assert r_zip.status_code == 200
        zip_data = r_zip.get_json()
        assert zip_data["verified"] is True
        assert zip_data["exported_by"] == "alice@cti"
        assert len(zip_data["bundle_sha256"]) == 64

        r_pr = client.post(f"/api/investigations/{inv_id}/export-bundle", json={"kind": "detection_pr"}, headers=hdr_bob)
        assert r_pr.status_code == 200
        pr_data = r_pr.get_json()
        assert pr_data["exported_by"] == "bob@ir"
        assert "pr_description_md" in pr_data

        r_nis2 = client.post(
            f"/api/investigations/{inv_id}/export-bundle",
            json={"kind": "nis2_sanitized", "target_tlp": "GREEN", "profile": "nis2_24h"},
            headers=hdr_carol,
        )
        assert r_nis2.status_code == 200
        nis2_data = r_nis2.get_json()
        assert nis2_data["residual_leak_check_passed"] is True
        assert "victim-srv.corp.local" not in nis2_data["sanitized_brief_md"]
        assert "10.22.4.18" not in nis2_data["sanitized_brief_md"]

        # 9. Team Audit Trail records all 3 distinct analysts & verifies chain intact
        r_aud = client.get(f"/api/investigations/{inv_id}/audit?limit=50", headers=hdr_alice)
        assert r_aud.status_code == 200
        aud = r_aud.get_json()
        assert aud["audit_chain_verified"] is True
        actors = {e["actor"] for e in aud["entries"]}
        assert {"alice@cti", "bob@ir", "carol@soc"}.issubset(actors)

        # Ensure rec1 stays intact in active receipts while rec2 is tombstoned
        g_final = client.get(f"/api/investigations/{inv_id}/graph", headers=hdr_alice).get_json()
        active_ids = {r["id"] for r in g_final["receipts"]}
        assert rec1["receipt_id"] in active_ids
        assert rec2["receipt_id"] not in active_ids
        assert rec2["receipt_id"] in g_final["retracted_receipts"]
    finally:
        store.close()


def test_console_html_strictly_airgapped_and_xss_safe() -> None:
    """Cockpit UI template must have zero external CDNs and zero innerHTML sinks."""
    html = (Path(__file__).resolve().parent.parent / "src" / "kermion" / "web" / "templates" / "console.html").read_text(
        encoding="utf-8"
    )
    assert "innerHTML" not in html
    assert "outerHTML" not in html
    assert "document.write" not in html
    assert "https://" not in html
    # Allow only the standard W3C SVG XML namespace URI; forbid any external http:// asset loads
    html_no_svg_ns = html.replace("http://www.w3.org/2000/svg", "")
    assert "http://" not in html_no_svg_ns
    assert "X-Kermion-Analyst" in html
    assert "Verify ACH Flip-Test" in html
    assert "Retract Receipt" in html
