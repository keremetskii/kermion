"""Tests for v0.5 Superpower Modules:
1. 3D Coverage Gap Mapping (DeTT&CT Visibility x Existence x Summiting the Pyramid STP 1-5)
2. Purple Team Adversary Emulation Compiler (Atomic Red Team YAML) & PEAK/TaHiTI Hunt Cards
3. Automated Abuse / Takedown Evidence Dossier Generator (Registrar / CDN / Origin / Telegram)
4. Autonomous RFI Answering Engine (corroborated answer + calibrated INSUFFICIENT_EVIDENCE abstention)
5. Extended SATs Suite (Key Assumptions Check, Premortem, I&W Tripwire Matrix)
6. Cybercrime Infostealer Log ITDR Parser (Live MFA-Bypassing Cookie vs Stale Password) & Slang Decoder
"""

from __future__ import annotations

from pathlib import Path

from kermion.cybercrime import decode_underground_slang, triage_stealer_log_dir
from kermion.detections.coverage_gap import (
    compute_3d_coverage_gaps,
    index_existing_detection_rules,
)
from kermion.engine import KermionEngine
from kermion.models import EntityType, ICD203Likelihood
from kermion.org_context import OrgContextProfile
from kermion.purple import compile_purple_team_package
from kermion.reporting.rfi import answer_rfi
from kermion.reporting.takedown import build_takedown_dossier
from kermion.sats import run_extended_sats
from kermion.storage import DualGraphStore


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_3d_coverage_gap_exposes_brittle_green_heatmap_and_blind_spots(tmp_path: Path) -> None:
    store = DualGraphStore(":memory:")
    engine = KermionEngine(store=store)
    inv = engine.start_investigation("APT TTP Gap Test", "Check detection gaps", EntityType.DOMAIN, "evil.example")
    engine.ingest_local_text(inv.id, "Observed T1059.001, T1555.003, and T1204.004.", "ttp_notes.txt")

    # Org has: 1 brittle Level-2 rule for T1059.001, 1 strong Level-4 rule for T1555.003, and NOTHING for T1204.004!
    rules_dir = tmp_path / "org_rules"
    rules_dir.mkdir()
    (rules_dir / "brittle_ps.yml").write_text(
        "title: Brittle Encoded PS\ndetection:\n  sel:\n    CommandLine|contains: 'powershell.exe -enc'\ntags:\n  - attack.t1059.001\n",
        encoding="utf-8",
    )
    (rules_dir / "strong_browser.yml").write_text(
        "title: Resilient Browser Cred Access\ndetection:\n  sel:\n    ParentImage: 'suspicious'\n    GrantedAccess: '0x1010'\ntags:\n  - attack.t1555.003\n",
        encoding="utf-8",
    )

    indexed = index_existing_detection_rules(rules_dir)
    gap_rep = compute_3d_coverage_gaps(
        store,
        inv.id,
        existing_rules=indexed,
        available_telemetry={"edr_file_access", "sysmon_eid_10", "windows_powershell_4104"},  # Missing sysmon_eid_1!
    )
    by_tid = {r.technique_id: r for r in gap_rep.rows}
    assert by_tid["T1059.001"].robustness_verdict == "BRITTLE_GREEN_HEATMAP"
    assert by_tid["T1555.003"].robustness_verdict == "RESILIENT"
    assert by_tid["T1204.004"].robustness_verdict == "BLIND"
    assert "sysmon_eid_1" in by_tid["T1204.004"].visibility_gap
    assert "3D Threat-Informed Coverage Gap Map" in gap_rep.to_markdown()
    store.close()


def test_purple_team_emulation_takedown_rfi_and_extended_sats() -> None:
    store = DualGraphStore(":memory:")
    engine = KermionEngine(store=store)
    inv = engine.start_investigation(
        title="CzechBank Phishing & Stealer Wave",
        objective="Track CzechBank phishing behind Cloudflare",
        seed_type=EntityType.DOMAIN,
        seed_value="login-czechbank.example",
    )
    engine.ingest_local_text(
        inv.id,
        (
            "Domain login-czechbank[.]example proxies via 104.21.45.12, origin 45.133.1.55, "
            "exfiltrates via 7123456789:AAHfakeStealerTokenExample1234567890 using T1059.001 and T1566.002 and CVE-2024-21887."
        ),
        "intel_dump.txt",
    )

    # 1. Purple Team Package (Atomic Red Team YAML + PEAK/TaHiTI Hunt Cards)
    pkg = compile_purple_team_package(store, inv.id)
    assert "T1059.001" in pkg.atomic_red_team_yaml
    assert "T1566.002" in pkg.atomic_red_team_yaml
    assert len(pkg.hunt_cards) == 2
    assert "DeviceProcessEvents" in pkg.hunt_cards[0].hunt_kql

    # 2. Automated Takedown Evidence Dossier (Registrar + CDN + Origin Host + Telegram Abuse!)
    td = build_takedown_dossier(store, inv.id)
    channels = {n.channel for n in td.notices}
    assert {"registrar", "cdn_provider", "origin_host", "telegram_abuse"}.issubset(channels)
    assert len(td.receipt_manifest_sha256) >= 1

    # 3. Autonomous RFI Engine: answers grounded query AND abstains cleanly on unknown topic!
    org = OrgContextProfile.load_file(PROJECT_ROOT / "configs" / "org_profile.example.json")
    ans_hit = answer_rfi(store, "Are we exposed to login-czechbank.example or CVE-2024-21887?", org_profile=org)
    assert ans_hit.abstained is False
    assert ans_hit.org_exposure_verdict is not None
    assert "45.133.1.55" in ans_hit.supporting_entities or "cve:CVE-2024-21887" in ans_hit.supporting_entities

    ans_unknown = answer_rfi(store, "Did Antarctic Penguin APT attack our lunar satellite?")
    assert ans_unknown.abstained is True
    assert ans_unknown.likelihood == ICD203Likelihood.INSUFFICIENT_EVIDENCE
    assert ans_unknown.recommended_collection_playbook is not None

    # 4. Extended SATs (KAC + Premortem + I&W Tripwires)
    sats = run_extended_sats(store, inv.id)
    assert len(sats.key_assumptions) >= 2
    assert len(sats.premortem_scenarios) >= 2
    iw_states = {w.indicator_name: w.current_state for w in sats.iw_matrix}
    assert iw_states["Active Credential Exfiltration Channel"] == "Triggered"
    assert iw_states["Origin Infrastructure Exposure / Active C2"] == "Triggered"
    store.close()


def test_cybercrime_stealer_log_itdr_and_multilingual_slang(tmp_path: Path) -> None:
    log_dir = tmp_path / "LUMMA_VICTIM_001"
    (log_dir / "Cookies").mkdir(parents=True)
    (log_dir / "UserInformation.txt").write_text("HWID: 9F8A-7712-TEST\nIP: 192.0.2.55\nOS: Windows 11", encoding="utf-8")
    (log_dir / "Passwords.txt").write_text(
        "URL: https://ebanking.czechbank.example/login\nUsername: j.novak@czechbank.example\nPassword: Redacted123\n\n"
        "URL: https://random-forum.org\nUsername: gamer1\nPassword: xxx\n",
        encoding="utf-8",
    )
    # 1 LIVE unexpired MFA session cookie + 1 expired stale cookie
    (log_dir / "Cookies" / "Chrome_Default.txt").write_text(
        ".czechbank.example\tTRUE\t/\tTRUE\t1999999999\tESTSAUTHPERSISTENT\tSECRET_SESSION_TOKEN\n"
        ".czechbank.example\tTRUE\t/\tTRUE\t1500000000\tESTSAUTHPERSISTENT\tOLD_EXPIRED_TOKEN\n",
        encoding="utf-8",
    )

    rep = triage_stealer_log_dir(log_dir, target_domains=["czechbank.example"], now_epoch=1765800000)
    assert rep.hwid == "9F8A-7712-TEST"
    assert rep.total_credentials == 2
    assert len(rep.corporate_credential_hits) == 1
    assert len(rep.live_mfa_session_hits) == 1
    assert rep.live_mfa_session_hits[0].severity == "CRITICAL"
    assert "SESSION REVOCATION" in rep.live_mfa_session_hits[0].recommended_action

    # Multilingual Russian/CIS cybercrime slang normalizer
    annotated, glossary = decode_underground_slang("Продам свежий матрас с пролива, отличная отработка под дедик и залив")
    assert {"матрас", "отработка", "дедик", "залив"}.issubset(set(glossary.keys()))
    assert "Glossary Annotations" in annotated
