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
