"""Tests for .env autoloader, safe key masking, and Tier-1/Tier-2 CTI connectors."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

from kermion.connectors import (
    AlienVaultOTXConnector,
    CISAKEVConnector,
    CensysSearchConnector,
    ShodanSearchConnector,
    URLhausConnector,
    ValidinPassiveDNSConnector,
    VirusTotalPassiveConnector,
    build_all_configured_connectors,
)
from kermion.env import load_dotenv_if_present, summarize_configured_keys
from kermion.models import EntityType


def test_dotenv_loader_and_safe_key_summary(tmp_path: Path, monkeypatch) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "# comment\nGEMINI_API_KEY=secret_test_gemini_123\nABUSECH_AUTH_KEY=\"secret_abusech_456\"\nEMPTY_KEY=\n",
        encoding="utf-8",
    )
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)

    loaded = load_dotenv_if_present(env_file)
    assert loaded == env_file
    assert os.environ["GEMINI_API_KEY"] == "secret_test_gemini_123"
    assert os.environ["ABUSECH_AUTH_KEY"] == "secret_abusech_456"

    # Verify summary NEVER exposes secret values
    summary = summarize_configured_keys()
    raw_dump = str(summary)
    assert "secret_test_gemini_123" not in raw_dump
    assert "secret_abusech_456" not in raw_dump
    llm_rows = {r["var"]: r["configured"] for r in summary["LLM Providers"]}
    assert llm_rows["GEMINI_API_KEY"] is True


def test_build_all_configured_connectors_auto_discovers_env_keys(monkeypatch) -> None:
    for var in ("ABUSECH_AUTH_KEY", "VT_API_KEY", "VALIDIN_API_KEY", "OTX_API_KEY", "SHODAN_API_KEY", "CENSYS_API_ID", "CENSYS_API_SECRET"):
        monkeypatch.delenv(var, raising=False)

    base_names = {c.name for c in build_all_configured_connectors()}
    assert "cisa_kev" in base_names
    assert "virustotal_passive" not in base_names

    monkeypatch.setenv("ABUSECH_AUTH_KEY", "k1")
    monkeypatch.setenv("VT_API_KEY", "k2")
    monkeypatch.setenv("VALIDIN_API_KEY", "k3")
    monkeypatch.setenv("OTX_API_KEY", "k4")
    monkeypatch.setenv("SHODAN_API_KEY", "k5")
    monkeypatch.setenv("CENSYS_API_ID", "id")
    monkeypatch.setenv("CENSYS_API_SECRET", "sec")

    full_names = {c.name for c in build_all_configured_connectors()}
    for expected in ("abusech_threatfox", "abusech_malwarebazaar", "abusech_urlhaus", "virustotal_passive", "validin_pdns", "alienvault_otx", "shodan_api", "censys_v2"):
        assert expected in full_names


def test_tier1_and_tier2_connectors_parse_live_schemas_cleanly() -> None:
    def _mock_resp(payload: dict, status: int = 200) -> MagicMock:
        m = MagicMock()
        m.status_code = status
        m.json.return_value = payload
        m.raise_for_status.return_value = None
        return m

    # URLhaus
    with patch("requests.post", return_value=_mock_resp({"urls": [{"url": "http://bad.example/a.exe", "url_status": "online", "threat": "malware_download", "tags": ["Lumma"]}]})):
        res = URLhausConnector(auth_key="k").fetch(EntityType.DOMAIN, "bad.example")
        assert any(et == EntityType.URL for et, _, _ in res.entities)

    # VirusTotal Passive
    vt_payload = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 12, "suspicious": 1},
                "reputation": -45,
                "tags": ["phishing"],
                "asn": 49981,
                "as_owner": "Dedicated Host",
                "last_https_certificate": {"thumbprint_sha256": "abc123", "issuer": {"CN": "CustomC2"}, "extensions": {"subject_alternative_name": ["bad.example"]}},
            }
        }
    }
    with patch("requests.get", return_value=_mock_resp(vt_payload)):
        res = VirusTotalPassiveConnector(api_key="k").fetch(EntityType.IP, "185.220.101.42")
        assert any(et == EntityType.CERTIFICATE for et, _, _ in res.entities)
        assert any(et == EntityType.ASN and v == "AS49981" for et, v, _ in res.entities)

    # Validin Passive DNS
    val_payload = {"records": {"A": [{"value": "185.220.101.42", "first_seen": "2026-01-01", "last_seen": "2026-12-01"}]}}
    with patch("requests.get", return_value=_mock_resp(val_payload)):
        res = ValidinPassiveDNSConnector(api_key="k").fetch(EntityType.DOMAIN, "lure.example")
        assert any(et == EntityType.IP and v == "185.220.101.42" for et, v, _ in res.entities)

    # AlienVault OTX
    otx_payload = {"pulse_info": {"pulses": [{"name": "Lumma Campaign", "adversary": "FIN-Cluster"}]}}
    with patch("requests.get", return_value=_mock_resp(otx_payload)):
        res = AlienVaultOTXConnector(api_key="k").fetch(EntityType.DOMAIN, "lure.example")
        assert any(et == EntityType.INTRUSION_SET and v == "FIN-Cluster" for et, v, _ in res.entities)

    # Shodan Favicon Search
    sho_payload = {"total": 2, "matches": [{"ip_str": "185.220.101.42", "org": "Bulletproof", "port": 443}]}
    with patch("requests.get", return_value=_mock_resp(sho_payload)):
        res = ShodanSearchConnector(api_key="k").fetch(EntityType.FAVICON_HASH, "-12345")
        assert any(et == EntityType.IP and v == "185.220.101.42" for et, v, _ in res.entities)

    # Censys Host
    cen_payload = {"result": {"services": [{"port": 443}, {"port": 8080}], "autonomous_system": {"asn": 49981, "name": "Host"}}}
    with patch("requests.get", return_value=_mock_resp(cen_payload)):
        res = CensysSearchConnector(api_id="id", api_secret="sec").fetch(EntityType.IP, "185.220.101.42")
        assert any(et == EntityType.ASN and v == "AS49981" for et, v, _ in res.entities)

    # CISA KEV
    kev_payload = {"vulnerabilities": [{"cveID": "CVE-2024-21887", "vendorProject": "Ivanti", "product": "Connect Secure", "dateAdded": "2024-01-10", "knownRansomwareCampaignUse": "Known"}]}
    with patch("requests.get", return_value=_mock_resp(kev_payload)):
        res = CISAKEVConnector().fetch(EntityType.CVE, "CVE-2024-21887")
        assert res.entities[0][2]["in_cisa_kev"] is True


def test_pyproject_toml_is_valid_pep621() -> None:
    import tomllib

    pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
    data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    project = data["project"]
    assert isinstance(project.get("dependencies"), list) and len(project["dependencies"]) >= 5
    urls = project.get("urls", {})
    assert "dependencies" not in urls
    assert all(isinstance(v, str) and v.startswith("https://") for v in urls.values())


def test_live_run_guards_cardinality_gate_urlscan_censys_and_apex_domain() -> None:
    from kermion.connectors.keyless_osint import UrlscanSearchConnector, extract_apex_domain

    # Apex domain helper for RDAP/DoH subdomain pivoting
    assert extract_apex_domain("lc.bonus202.org") == "bonus202.org"
    assert extract_apex_domain("a.b.bank.co.uk") == "bank.co.uk"

    # Urlscan skips FAVICON_HASH without API key (avoids anonymous HTTP 403), enables with API key
    assert UrlscanSearchConnector(api_key="").supports(EntityType.DOMAIN) is True
    assert UrlscanSearchConnector(api_key="").supports(EntityType.FAVICON_HASH) is False
    assert UrlscanSearchConnector(api_key="test-key").supports(EntityType.FAVICON_HASH) is True

    # Shodan Global Cardinality Gate rejects generic 16k-host default favicon pollution
    m_sho = MagicMock()
    m_sho.status_code = 200
    m_sho.raise_for_status.return_value = None
    m_sho.json.return_value = {
        "total": 16071,
        "matches": [{"ip_str": f"198.51.100.{i}", "org": "Generic Cloud", "port": 80} for i in range(1, 21)],
    }
    with patch("requests.get", return_value=m_sho):
        res = ShodanSearchConnector(api_key="k").fetch(EntityType.FAVICON_HASH, "-2083333813")
        assert res.raw_payload["cardinality_gated"] is True
        assert res.relationships == []
        assert not any(et == EntityType.IP for et, _, _ in res.entities)
        assert res.entities[0][2]["generic_artifact_noise"] is True

    # Censys 403 degrades gracefully without crashing the investigation loop
    m_cen = MagicMock()
    m_cen.status_code = 403
    with patch("requests.get", return_value=m_cen):
        res = CensysSearchConnector(api_id="id", api_secret="sec").fetch(EntityType.IP, "8.216.33.83")
        assert res.entities == []
        assert res.raw_payload["status"] == 403


def test_report_generator_excludes_reroute_cdn_ips_and_defangs_live_facts() -> None:
    from kermion.engine import KermionEngine
    from kermion.models import EntityType, ExplorationNodeType, HygieneAction
    from kermion.reporting import MicroSlotReportGenerator, compile_factsheet_from_store, get_builtin_profile
    from kermion.storage import DualGraphStore

    store = DualGraphStore(":memory:")
    engine = KermionEngine(store=store)
    inv = engine.start_investigation(
        title="Live Vidar Pivot: lc.bonus202.org",
        objective="Map Vidar C2 infrastructure without Cloudflare CDN leakage",
        seed_type=EntityType.DOMAIN,
        seed_value="lc.bonus202.org",
    )
    # Ingest Cloudflare CDN IP 104.21.53.75 (automatically marked REROUTE by Pivot Hygiene!)
    engine.ingest_local_text(inv.id, "Passive DNS links lc.bonus202.org to Cloudflare CDN 104.21.53.75.", "dns.txt")
    # Add low-signal zero-hit fact BEFORE high-signal Vidar hit (mimicking live run ordering)
    store.add_exploration_node(
        inv.id,
        ExplorationNodeType.FACT,
        "urlscan lookup",
        content={"facts": ["urlscan.io passive index returned 0 historical scan(s) for domain:lc.bonus202.org."]},
        admiralty_grade="B3",
    )
    store.add_exploration_node(
        inv.id,
        ExplorationNodeType.FACT,
        "threatfox lookup",
        content={"facts": ["ThreatFox matched 3 IOC record(s) for lc.bonus202.org; malware families=['Vidar']."]},
        admiralty_grade="B3",
    )

    fs = compile_factsheet_from_store(store, inv.id)
    ioc_vals = {ind.technical_value for ind in fs.indicators}
    assert "lc.bonus202.org" in ioc_vals
    assert "104.21.53.75" not in ioc_vals  # Cloudflare REROUTE IP MUST NOT leak into IOC blocklist!

    profile = get_builtin_profile("campaign_attribution")
    rep = MicroSlotReportGenerator().generate(fs, profile)
    assert rep.overall_lint_passed is True
    assert rep.overall_quality_score >= 95
    # Verify prose slots defanged live domain and prioritized ThreatFox Vidar hit ahead of 0-scan fact
    bluf_section = rep.markdown.split("## Executive Summary (BLUF)")[1].split("## Key Judgments")[0]
    assert "lc[.]bonus202[.]org" in bluf_section
    assert "lc.bonus202.org" not in bluf_section
    assert bluf_section.index("Vidar") < bluf_section.index("returned 0")
    store.close()


def test_gtig_autopsy_fixes_ptr_hygiene_and_otx_pulse_cve_expansion() -> None:
    from kermion.hygiene import PivotHygieneEngine
    from kermion.models import HygieneAction

    hyg = PivotHygieneEngine()
    # ISP/VPS reverse-DNS PTR hostnames must be REROUTEd (never treated as C2/phishing domains!)
    v1 = hyg.evaluate(EntityType.DOMAIN, "static.66.89.9.176.clients.your-server.de")
    v2 = hyg.evaluate(EntityType.DOMAIN, "node-y.ll-118-174.static.totisp.net")
    assert v1.action == HygieneAction.REROUTE and v1.category == "isp_vps_reverse_ptr"
    assert v2.action == HygieneAction.REROUTE and v2.category == "isp_vps_reverse_ptr"

    # Real adversary domain stays ALLOW
    v_ok = hyg.evaluate(EntityType.DOMAIN, "lc.bonus202.org")
    assert v_ok.action == HygieneAction.ALLOW

    # OTX focused pulse expansion extracts CVEs and co-occurring campaign IPs (cardinality-gated)
    def _otx_side_effect(url, **kwargs):
        m = MagicMock()
        m.status_code = 200
        m.raise_for_status.return_value = None
        if "/general" in url:
            m.json.return_value = {
                "pulse_info": {
                    "pulses": [
                        {"id": "pulse123", "name": "ARMORY CASTLE Exploits CVE-2026-123890", "tags": ["vsphere"]}
                    ]
                }
            }
        elif "/pulses/pulse123/indicators" in url:
            m.json.return_value = {
                "count": 3,
                "results": [
                    {"type": "IPv4", "indicator": "118.174.128.36"},
                    {"type": "IPv4", "indicator": "118.174.128.38"},
                    {"type": "CVE", "indicator": "CVE-2025-22457"},
                ],
            }
        else:
            m.json.return_value = {"passive_dns": []}
        return m

    with patch("requests.get", side_effect=_otx_side_effect):
        res = AlienVaultOTXConnector(api_key="k").fetch(EntityType.IP, "118.174.128.34")
        vals = {(et, v) for et, v, _ in res.entities}
        assert (EntityType.CVE, "CVE-2026-123890") in vals
        assert (EntityType.CVE, "CVE-2025-22457") in vals
        assert (EntityType.IP, "118.174.128.36") in vals
        assert (EntityType.IP, "118.174.128.38") in vals
