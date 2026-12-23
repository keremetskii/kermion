"""Tier-1 Free-Key & Ransomware Passive Connectors (2025-2026 Verified Endpoints).

- Abuse.ch Unified Suite (single free `ABUSECH_AUTH_KEY` from https://auth.abuse.ch/):
  * ThreatFoxConnector (`POST https://threatfox-api.abuse.ch/api/v1/`)
  * MalwareBazaarConnector (`POST https://mb-api.abuse.ch/api/v1/`)
  * URLhausConnector (`POST https://urlhaus-api.abuse.ch/api/v1/host/`)
- RansomwareLiveConnector (keyless v2 + optional free PRO key `RANSOMWARE_LIVE_API_KEY`)
- AlienVaultOTXConnector (free `OTX_API_KEY`)
- NVD2Connector (keyless 5 req/30s OR free `NVD_API_KEY` 50 req/30s)
"""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import quote

import requests

from ..hygiene import is_commercial_vps_asn
from ..models import ConnectorResult, EntityType, RelationshipType
from .base import BaseConnector


USER_AGENT = "Kermion-CTI/0.1.0 (defensive-cti-research; apache-2.0)"
DEFAULT_TIMEOUT = 15


class ThreatFoxConnector(BaseConnector):
    """Abuse.ch ThreatFox IOC & C2 lookup (requires single free ABUSECH_AUTH_KEY)."""

    name = "abusech_threatfox"
    supported_entity_types = (EntityType.IP, EntityType.DOMAIN, EntityType.SHA256)
    is_external = True
    is_active = False
    min_interval_seconds = 0.5

    def __init__(self, auth_key: str | None = None) -> None:
        super().__init__()
        self.auth_key = auth_key or os.getenv("ABUSECH_AUTH_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not self.auth_key:
            raise RuntimeError("ABUSECH_AUTH_KEY is required (free registration at https://auth.abuse.ch/).")
        url = "https://threatfox-api.abuse.ch/api/v1/"
        resp = requests.post(
            url,
            headers={"Auth-Key": self.auth_key, "User-Agent": USER_AGENT},
            json={"query": "search_ioc", "search_term": value},
            timeout=DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        rows = data.get("data") if isinstance(data.get("data"), list) else []

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        families: set[str] = set()
        for item in rows[:20]:
            fam = item.get("malware_printable") or item.get("malware")
            if fam:
                families.add(str(fam))
                entities.append(
                    (EntityType.MALWARE, str(fam), {"confidence_level": item.get("confidence_level"), "threat_type": item.get("threat_type")})
                )
                rels.append((entity_type, value, RelationshipType.ASSOCIATED_WITH, EntityType.MALWARE, str(fam), {}))

        if rows:
            entities.insert(
                0,
                (
                    entity_type,
                    value,
                    {
                        "threatfox_hits": len(rows),
                        "threatfox_families": sorted(families),
                        "corroborated": True,
                        "entity_disposition": "confirmed_ioc",
                    },
                ),
            )

        facts = [f"ThreatFox matched {len(rows)} IOC record(s) for {value}; malware families={sorted(families)}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=f"{url}?search_ioc={value}",
            raw_payload=data,
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"abusech_threatfox:{value}",
        )


class MalwareBazaarConnector(BaseConnector):
    """Abuse.ch MalwareBazaar hash lookup (uses same free ABUSECH_AUTH_KEY)."""

    name = "abusech_malwarebazaar"
    supported_entity_types = (EntityType.SHA256,)
    is_external = True
    is_active = False
    min_interval_seconds = 0.5

    def __init__(self, auth_key: str | None = None) -> None:
        super().__init__()
        self.auth_key = auth_key or os.getenv("ABUSECH_AUTH_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not self.auth_key:
            raise RuntimeError("ABUSECH_AUTH_KEY is required (free registration at https://auth.abuse.ch/).")
        url = "https://mb-api.abuse.ch/api/v1/"
        resp = requests.post(
            url,
            headers={"Auth-Key": self.auth_key, "User-Agent": USER_AGENT},
            data={"query": "get_info", "hash": value},
            timeout=DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        rows = data.get("data") if isinstance(data.get("data"), list) else []

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        sigs: list[str] = []
        seen_sigs: set[str] = set()
        tags_seen: set[str] = set()
        for item in rows[:5]:
            sig = item.get("signature")
            if sig:
                sig_s = str(sig).strip()
                if sig_s and sig_s.lower() not in seen_sigs:
                    seen_sigs.add(sig_s.lower())
                    sigs.append(sig_s)
                entities.append(
                    (
                        EntityType.MALWARE,
                        sig_s,
                        {
                            "imphash": item.get("imphash"),
                            "tlsh": item.get("tlsh"),
                            "file_type": item.get("file_type") or item.get("file_type_mime"),
                        },
                    )
                )
                rels.append((EntityType.SHA256, value, RelationshipType.ASSOCIATED_WITH, EntityType.MALWARE, sig_s, {}))
            for t in item.get("tags") or []:
                if t:
                    tags_seen.add(str(t))

        if rows:
            first = rows[0]
            file_type = str(first.get("file_type") or first.get("file_type_mime") or "unknown")
            file_arch = str(first.get("file_arch") or "")
            file_name = str(first.get("file_name") or "")
            first_seen = str(first.get("first_seen") or "unknown")
            tags_sorted = sorted(tags_seen)[:10]
            entities.insert(
                0,
                (
                    EntityType.SHA256,
                    value,
                    {
                        "malwarebazaar_hits": len(rows),
                        "malwarebazaar_signatures": sigs,
                        "malwarebazaar_file_type": file_type,
                        "malwarebazaar_file_arch": file_arch,
                        "malwarebazaar_file_name": file_name,
                        "malwarebazaar_first_seen": first_seen,
                        "malwarebazaar_tags": tags_sorted,
                        "corroborated": True,
                        "entity_disposition": "confirmed_ioc",
                    },
                ),
            )
            arch_bit = f" ({file_arch})" if file_arch else ""
            fname_bit = f", file_name={file_name}" if file_name else ""
            facts = [
                f"MalwareBazaar HIT for SHA-256 {value[:16]}... ({len(rows)} sample record(s)): "
                f"signature={sigs or ['unclassified']}, file_type={file_type}{arch_bit}{fname_bit}, "
                f"first_seen={first_seen}, tags={tags_sorted[:8]}."
            ]
        else:
            facts = [f"MalwareBazaar returned 0 sample record(s) for SHA-256 {value[:16]}..."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=f"{url}?get_info={value}",
            raw_payload=data,
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"abusech_mb:{value}",
        )


class RansomwareLiveConnector(BaseConnector):
    """Ransomware.live victim & group lookup (keyless v2 OR free PRO key)."""

    name = "ransomware_live"
    supported_entity_types = (EntityType.DOMAIN, EntityType.INTRUSION_SET, EntityType.CAMPAIGN)
    is_external = True
    is_active = False
    min_interval_seconds = 1.5

    def __init__(self, pro_api_key: str | None = None) -> None:
        super().__init__()
        self.pro_api_key = pro_api_key or os.getenv("RANSOMWARE_LIVE_API_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        headers = {"User-Agent": USER_AGENT}
        if self.pro_api_key:
            url = f"https://api-pro.ransomware.live/victims/search?q={quote(value)}"
            headers["X-API-KEY"] = self.pro_api_key
        else:
            url = f"https://api.ransomware.live/v2/searchvictims/{quote(value)}"

        resp = requests.get(url, headers=headers, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        victims = data if isinstance(data, list) else data.get("victims", [])

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        groups: set[str] = set()
        for v in victims[:20]:
            grp = v.get("group_name") or v.get("group")
            if grp:
                groups.add(str(grp))
                entities.append((EntityType.INTRUSION_SET, str(grp), {"source": "ransomware_live"}))
                rels.append((EntityType.INTRUSION_SET, str(grp), RelationshipType.ASSOCIATED_WITH, entity_type, value, {}))

        facts = [f"ransomware.live matched {len(victims)} leak-site claim(s) for '{value}'; groups={sorted(groups)}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={"query": value, "count": len(victims), "sample": victims[:10]},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"ransomware_live:{value}",
        )


class NVD2Connector(BaseConnector):
    """Authoritative NIST NVD API 2.0 CVE enrichment (keyless or 10x faster with free NVD_API_KEY)."""

    name = "nvd_api_2"
    supported_entity_types = (EntityType.CVE,)
    is_external = True
    is_active = False
    min_interval_seconds = 1.0

    def __init__(self, api_key: str | None = None) -> None:
        super().__init__()
        self.api_key = api_key or os.getenv("NVD_API_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        cve = value.upper()
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={quote(cve)}"
        headers = {"User-Agent": USER_AGENT}
        if self.api_key:
            headers["apiKey"] = self.api_key
        resp = requests.get(url, headers=headers, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        vulns = data.get("vulnerabilities", [])
        cvss_score = None
        cvss_vector = None
        description = ""
        cwes: list[str] = []
        published = None
        if vulns:
            cve_obj = vulns[0].get("cve", {})
            published = cve_obj.get("published")
            for desc_item in cve_obj.get("descriptions", []):
                if isinstance(desc_item, dict) and desc_item.get("lang") == "en" and desc_item.get("value"):
                    description = str(desc_item["value"]).strip()
                    break
            metrics = cve_obj.get("metrics", {})
            for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                if metrics.get(key):
                    cvss_data = metrics[key][0].get("cvssData", {})
                    cvss_score = cvss_data.get("baseScore")
                    cvss_vector = cvss_data.get("vectorString")
                    break
            for weak in cve_obj.get("weaknesses", []):
                if not isinstance(weak, dict):
                    continue
                for wd in weak.get("description", []):
                    val_w = str(wd.get("value", "")).strip().upper()
                    if val_w.startswith("CWE-") and val_w not in cwes:
                        cwes.append(val_w)

        entities = [
            (
                EntityType.CVE,
                cve,
                {
                    "nvd_cvss": cvss_score,
                    "nvd_cvss_vector": cvss_vector,
                    "nvd_cwes": cwes,
                    "nvd_published": published,
                    "nvd_description": description[:400],
                },
            )
        ]
        vec_bit = f" ({cvss_vector})" if cvss_vector else ""
        cwe_bit = f", cwes={cwes}" if cwes else ""
        desc_bit = f", summary={description[:240]}" if description else ""
        facts = [f"NVD 2.0 for {cve}: base_cvss={cvss_score}{vec_bit}{cwe_bit}{desc_bit}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={
                "cve": cve,
                "cvss": cvss_score,
                "cvss_vector": cvss_vector,
                "cwes": cwes,
                "published": published,
                "description": description[:1000],
                "totalResults": data.get("totalResults", 0),
            },
            entities=entities,
            relationships=[],
            facts=facts,
            root_origin_id=f"nist_nvd:{cve}",
        )


class URLhausConnector(BaseConnector):
    """Abuse.ch URLhaus host lookup (uses same free ABUSECH_AUTH_KEY)."""

    name = "abusech_urlhaus"
    supported_entity_types = (EntityType.DOMAIN, EntityType.IP)
    is_external = True
    is_active = False
    min_interval_seconds = 0.5

    def __init__(self, auth_key: str | None = None) -> None:
        super().__init__()
        self.auth_key = auth_key if auth_key is not None else os.getenv("ABUSECH_AUTH_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not self.auth_key:
            raise RuntimeError("ABUSECH_AUTH_KEY is required (free at https://auth.abuse.ch/).")
        url = "https://urlhaus-api.abuse.ch/v1/host/"
        resp = requests.post(
            url,
            headers={"Auth-Key": self.auth_key, "User-Agent": USER_AGENT},
            data={"host": value},
            timeout=DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        urls = data.get("urls") if isinstance(data.get("urls"), list) else []

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        tags: set[str] = set()
        for item in urls[:15]:
            for t in item.get("tags") or []:
                tags.add(str(t))
            uval = item.get("url")
            if uval:
                entities.append((EntityType.URL, str(uval), {"url_status": item.get("url_status"), "threat": item.get("threat")}))
                rels.append((entity_type, value, RelationshipType.ASSOCIATED_WITH, EntityType.URL, str(uval), {"via": "urlhaus"}))

        facts = [f"URLhaus matched {len(urls)} malicious URL(s) on {value}; tags={sorted(tags)[:10]}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=f"{url}?host={value}",
            raw_payload={"host": value, "url_count": len(urls), "sample": urls[:10]},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"abusech_urlhaus:{value}",
        )


class VirusTotalPassiveConnector(BaseConnector):
    """VirusTotal API v3 strictly passive lookups (free tier 500 req/day; NEVER uploads/submits!)."""

    name = "virustotal_passive"
    supported_entity_types = (EntityType.IP, EntityType.DOMAIN, EntityType.SHA256)
    is_external = True
    is_active = False
    min_interval_seconds = 15.5  # respects Free API 4 req/min cap safely

    def __init__(self, api_key: str | None = None) -> None:
        super().__init__()
        self.api_key = api_key if api_key is not None else os.getenv("VT_API_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not self.api_key:
            raise RuntimeError("VT_API_KEY is required for VirusTotal passive lookups.")
        endpoint_map = {
            EntityType.IP: f"ip_addresses/{quote(value)}",
            EntityType.DOMAIN: f"domains/{quote(value)}",
            EntityType.SHA256: f"files/{quote(value)}",
        }
        url = f"https://www.virustotal.com/api/v3/{endpoint_map[entity_type]}"
        resp = requests.get(url, headers={"x-apikey": self.api_key, "User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
        if resp.status_code == 404:
            return ConnectorResult(
                source_name=self.name,
                query_ref=url,
                raw_payload={"status": 404, "value": value},
                facts=[f"VirusTotal has no passive record for {value}."],
                root_origin_id=f"vt:{entity_type.value}:{value}",
            )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal = int(stats.get("malicious", 0))
        susp = int(stats.get("suspicious", 0))
        tags = attrs.get("tags", [])

        ent_meta: dict[str, Any] = {
            "vt_malicious": mal,
            "vt_suspicious": susp,
            "vt_reputation": attrs.get("reputation"),
            "vt_tags": tags[:10],
        }
        if mal > 0:
            ent_meta["corroborated"] = True
            ent_meta["entity_disposition"] = "confirmed_ioc"
        entities: list[tuple[EntityType, str, dict[str, Any]]] = [(entity_type, value, ent_meta)]
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []

        asn = attrs.get("asn")
        if entity_type == EntityType.IP and asn:
            asn_str = f"AS{asn}"
            entities.append((EntityType.ASN, asn_str, {"as_owner": attrs.get("as_owner")}))
            rels.append((EntityType.IP, value, RelationshipType.HOSTED_ON_ASN, EntityType.ASN, asn_str, {"via": "virustotal"}))

        cert = attrs.get("last_https_certificate", {})
        thumb = cert.get("thumbprint_sha256")
        if thumb:
            subj_dict = cert.get("subject") if isinstance(cert.get("subject"), dict) else {}
            iss_dict = cert.get("issuer") if isinstance(cert.get("issuer"), dict) else {}
            subject_str = ", ".join(f"{k}={v}" for k, v in subj_dict.items() if v)
            issuer_cn = str(iss_dict.get("CN", "") or ", ".join(f"{k}={v}" for k, v in iss_dict.items() if v))
            san_list = cert.get("extensions", {}).get("subject_alternative_name", [])
            ent_meta["vt_tls_thumbprint"] = thumb
            if subject_str:
                ent_meta["tls_subject"] = subject_str
            if issuer_cn:
                ent_meta["tls_issuer"] = issuer_cn
            entities.append(
                (
                    EntityType.CERTIFICATE,
                    f"vt_cert:{thumb}",
                    {
                        "subject": subject_str,
                        "issuer": issuer_cn,
                        "san_count": len(san_list) if isinstance(san_list, list) else 1,
                    },
                )
            )
            rels.append((entity_type, value, RelationshipType.USES_CERTIFICATE, EntityType.CERTIFICATE, f"vt_cert:{thumb}", {"via": "virustotal"}))

        # Extract historical DNS records already included in VirusTotal domain payload (0 extra API calls!)
        if entity_type == EntityType.DOMAIN:
            for rec in attrs.get("last_dns_records", [])[:25]:
                if isinstance(rec, dict) and rec.get("type") == "A" and rec.get("value"):
                    ip_val = str(rec["value"])
                    entities.append((EntityType.IP, ip_val, {"source": "virustotal_dns"}))
                    rels.append((EntityType.DOMAIN, value, RelationshipType.RESOLVES_TO, EntityType.IP, ip_val, {"via": "virustotal"}))

        facts = [f"VirusTotal passive lookup for {value}: malicious={mal}, suspicious={susp}, reputation={attrs.get('reputation')}, tags={tags[:5]}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={
                "value": value,
                "stats": stats,
                "reputation": attrs.get("reputation"),
                "tags": tags[:10],
                "tls_subject": ent_meta.get("tls_subject"),
                "tls_issuer": ent_meta.get("tls_issuer"),
                "tls_thumbprint": thumb,
            },
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"vt:{entity_type.value}:{value}",
        )


class ValidinPassiveDNSConnector(BaseConnector):
    """Validin Community/Free Passive DNS history connector (4+ years pDNS history)."""

    name = "validin_pdns"
    supported_entity_types = (EntityType.DOMAIN, EntityType.IP)
    is_external = True
    is_active = False
    min_interval_seconds = 1.5

    def __init__(self, api_key: str | None = None) -> None:
        super().__init__()
        self.api_key = api_key if api_key is not None else os.getenv("VALIDIN_API_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not self.api_key:
            raise RuntimeError("VALIDIN_API_KEY is required (free Community tier at https://app.validin.com/).")
        kind = "domain" if entity_type == EntityType.DOMAIN else "ip"
        url = f"https://app.validin.com/api/axon/{kind}/dns/history/{quote(value)}"
        resp = requests.get(
            url,
            headers={"Authorization": f"BEARER {self.api_key}", "User-Agent": USER_AGENT},
            timeout=DEFAULT_TIMEOUT,
        )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        records = data.get("records", {}) if isinstance(data.get("records"), dict) else {}

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        a_rows = records.get("A", []) if isinstance(records.get("A"), list) else []
        for row in a_rows[:25]:
            ip_val = row.get("value") if entity_type == EntityType.DOMAIN else value
            dom_val = value if entity_type == EntityType.DOMAIN else row.get("key")
            if ip_val and dom_val:
                if entity_type == EntityType.IP:
                    entities.append((EntityType.IP, str(ip_val), {"pdns_source": "validin", "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen")}))
                    entities.append(
                        (
                            EntityType.DOMAIN,
                            str(dom_val),
                            {
                                "pdns_source": "validin",
                                "source": "validin_pdns",
                                "entity_disposition": "hunting_lead",
                                "corroborated": False,
                            },
                        )
                    )
                else:
                    entities.append(
                        (
                            EntityType.IP,
                            str(ip_val),
                            {
                                "pdns_source": "validin",
                                "source": "validin_pdns",
                                "first_seen": row.get("first_seen"),
                                "last_seen": row.get("last_seen"),
                                "entity_disposition": "hunting_lead",
                                "corroborated": False,
                            },
                        )
                    )
                    entities.append((EntityType.DOMAIN, str(dom_val), {"pdns_source": "validin"}))
                rels.append((EntityType.DOMAIN, str(dom_val), RelationshipType.RESOLVES_TO, EntityType.IP, str(ip_val), {"via": "validin_pdns"}))

        facts = [f"Validin Passive DNS for {value}: retrieved {len(a_rows)} historical A record(s)."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={"query": value, "a_count": len(a_rows), "sample": a_rows[:15]},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"validin_pdns:{value}",
        )


class AlienVaultOTXConnector(BaseConnector):
    """AlienVault OTX free threat-pulse lookup."""

    name = "alienvault_otx"
    supported_entity_types = (EntityType.IP, EntityType.DOMAIN, EntityType.SHA256)
    is_external = True
    is_active = False
    min_interval_seconds = 1.0

    def __init__(self, api_key: str | None = None) -> None:
        super().__init__()
        self.api_key = api_key if api_key is not None else os.getenv("OTX_API_KEY", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not self.api_key:
            raise RuntimeError("OTX_API_KEY is required (free at https://otx.alienvault.com/api).")
        kind_map = {EntityType.IP: "IPv4", EntityType.DOMAIN: "domain", EntityType.SHA256: "file"}
        url = f"https://otx.alienvault.com/api/v1/indicators/{kind_map[entity_type]}/{quote(value)}/general"
        resp = requests.get(url, headers={"X-OTX-API-KEY": self.api_key, "User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        pulses = data.get("pulse_info", {}).get("pulses", [])
        # Deduplicate pulses by lowercase name preserving order so duplicate community pulses
        # never crowd out distinct campaign titles (e.g. UNC6201 / GRIMBOLT / BRICKSTORM).
        unique_pulses: list[dict[str, Any]] = []
        unique_pulse_names: list[str] = []
        seen_pnames: set[str] = set()
        for p in pulses:
            if not isinstance(p, dict):
                continue
            pn = str(p.get("name", "")).strip()
            pn_key = pn.lower()
            if pn and pn_key not in seen_pnames:
                seen_pnames.add(pn_key)
                unique_pulse_names.append(pn)
                unique_pulses.append(p)
            elif not pn:
                unique_pulses.append(p)
        pulse_names = unique_pulse_names[:10]

        otx_meta: dict[str, Any] = {
            "otx_pulse_count": len(pulses),
            "otx_unique_pulse_count": len(unique_pulse_names),
            "otx_pulses": pulse_names,
        }
        # Note: Do NOT unilaterally set corroborated=True here — OTX is a single C3 community feed,
        # so an entity discovered via OTX pulse co-occurrence / pDNS must still require an independent
        # non-OTX provider (VT/MalwareBazaar/ThreatFox) to promote out of Unverified Hunting Leads.
        entities: list[tuple[EntityType, str, dict[str, Any]]] = [(entity_type, value, otx_meta)]
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        cve_re = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
        noisy_pulse_re = re.compile(r"\b(?:honeypot|bruteforce|scanner|blocklist|tor exit|mass scan|ssh attack|firehol)\b", re.I)
        digest_adv_re = re.compile(r"\b(?:digest|roundup|weekly|monthly|bulletin|newsletter|summary|update\s+\d+|https?://)\b", re.I)
        pulse_cves: set[str] = set()
        adversaries_seen: set[str] = set()
        cooccurring_added = 0
        pulses_expanded = 0

        for p in unique_pulses[:10]:
            pname = str(p.get("name", "")).strip()
            pid = str(p.get("id", "")).strip()
            adv = p.get("adversary")
            tags = p.get("tags") or []
            if adv:
                adv_s = str(adv).strip()
                # Skip multi-comma / >55-char newsletter digest strings masquerading as intrusion sets
                if adv_s and len(adv_s) <= 55 and adv_s.count(",") < 2 and ";" not in adv_s and not digest_adv_re.search(adv_s):
                    adversaries_seen.add(adv_s)
                    entities.append((EntityType.INTRUSION_SET, adv_s, {"source": "alienvault_otx"}))
                    rels.append((EntityType.INTRUSION_SET, adv_s, RelationshipType.ASSOCIATED_WITH, entity_type, value, {"via": "otx_pulse"}))

            # Extract CVEs cited in pulse titles/tags (e.g. CVE-2026-123890)
            blob = f"{pname} {' '.join(str(t) for t in tags)}"
            for cve in cve_re.findall(blob):
                cve_u = cve.upper()
                if cve_u not in pulse_cves:
                    pulse_cves.add(cve_u)
                    in_title = cve_u.lower() in pname.lower()
                    entities.append(
                        (
                            EntityType.CVE,
                            cve_u,
                            {
                                "source": "alienvault_otx_pulse",
                                "pulse": pname[:80],
                                "cve_context": "pulse_primary" if in_title else "pulse_tag",
                            },
                        )
                    )
                    rels.append((entity_type, value, RelationshipType.ASSOCIATED_WITH, EntityType.CVE, cve_u, {"via": "otx_pulse"}))

            # Cardinality-gated campaign pulse expansion: fetch co-occurring indicators for up to 2 focused pulses
            if pid and pname and not noisy_pulse_re.search(pname) and pulses_expanded < 2:
                try:
                    ind_url = f"https://otx.alienvault.com/api/v1/pulses/{quote(pid)}/indicators?limit=120"
                    ir = requests.get(ind_url, headers={"X-OTX-API-KEY": self.api_key, "User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
                    if ir.status_code == 200:
                        ind_data = ir.json()
                        ind_count = int(ind_data.get("count", len(ind_data.get("results", []))))
                        if 1 < ind_count <= 120:
                            pulses_expanded += 1
                            camp_label = pname[:90]
                            entities.append((EntityType.CAMPAIGN, camp_label, {"otx_pulse_id": pid, "indicator_count": ind_count}))
                            rels.append((EntityType.CAMPAIGN, camp_label, RelationshipType.ASSOCIATED_WITH, entity_type, value, {"via": "otx_pulse"}))
                            for ind in ind_data.get("results", [])[:35]:
                                itype = str(ind.get("type", "")).lower()
                                ival = str(ind.get("indicator", "")).strip()
                                if not ival or ival.lower() == value.lower():
                                    continue
                                if itype == "ipv4":
                                    entities.append(
                                        (
                                            EntityType.IP,
                                            ival,
                                            {
                                                "source": "otx_pulse_cooccurrence",
                                                "pulse": camp_label,
                                                "entity_disposition": "hunting_lead",
                                                "corroborated": False,
                                            },
                                        )
                                    )
                                    rels.append((EntityType.CAMPAIGN, camp_label, RelationshipType.ASSOCIATED_WITH, EntityType.IP, ival, {"via": "otx_pulse_cooccurrence"}))
                                    cooccurring_added += 1
                                elif itype in ("domain", "hostname"):
                                    entities.append(
                                        (
                                            EntityType.DOMAIN,
                                            ival.lower(),
                                            {
                                                "source": "otx_pulse_cooccurrence",
                                                "pulse": camp_label,
                                                "entity_disposition": "hunting_lead",
                                                "corroborated": False,
                                            },
                                        )
                                    )
                                    rels.append((EntityType.CAMPAIGN, camp_label, RelationshipType.ASSOCIATED_WITH, EntityType.DOMAIN, ival.lower(), {"via": "otx_pulse_cooccurrence"}))
                                    cooccurring_added += 1
                                elif itype == "cve":
                                    entities.append(
                                        (
                                            EntityType.CVE,
                                            ival.upper(),
                                            {
                                                "source": "otx_pulse_cooccurrence",
                                                "pulse": camp_label,
                                                "cve_context": "pulse_cooccurrence",
                                            },
                                        )
                                    )
                                    rels.append((EntityType.CAMPAIGN, camp_label, RelationshipType.ASSOCIATED_WITH, EntityType.CVE, ival.upper(), {"via": "otx_pulse_cooccurrence"}))
                                    cooccurring_added += 1
                                elif itype == "filehash-sha256":
                                    entities.append(
                                        (
                                            EntityType.SHA256,
                                            ival.lower(),
                                            {
                                                "source": "otx_pulse_cooccurrence",
                                                "pulse": camp_label,
                                                "entity_disposition": "hunting_lead",
                                                "corroborated": False,
                                            },
                                        )
                                    )
                                    rels.append((EntityType.CAMPAIGN, camp_label, RelationshipType.ASSOCIATED_WITH, EntityType.SHA256, ival.lower(), {"via": "otx_pulse_cooccurrence"}))
                                    cooccurring_added += 1
                except Exception:
                    pass

        # Also fetch free OTX passive DNS resolutions for domains/IPs.
        # Historical pDNS neighbors (especially on multi-tenant commercial VPS IPs) MUST start as
        # unverified hunting leads until independently corroborated!
        pdns_count = 0
        if entity_type in (EntityType.DOMAIN, EntityType.IP):
            try:
                pdns_url = f"https://otx.alienvault.com/api/v1/indicators/{kind_map[entity_type]}/{quote(value)}/passive_dns"
                pr = requests.get(pdns_url, headers={"X-OTX-API-KEY": self.api_key, "User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
                if pr.status_code == 200:
                    pdns_rows = pr.json().get("passive_dns", [])
                    pdns_count = len(pdns_rows)
                    for row in pdns_rows[:20]:
                        addr = str(row.get("address", "")).strip()
                        host = str(row.get("hostname", "")).strip().lower()
                        rtype = str(row.get("record_type", "")).upper()
                        if rtype == "A" and addr and host:
                            if entity_type == EntityType.IP:
                                entities.append(
                                    (
                                        EntityType.DOMAIN,
                                        host,
                                        {
                                            "source": "otx_pdns",
                                            "first": row.get("first"),
                                            "last": row.get("last"),
                                            "entity_disposition": "hunting_lead",
                                            "corroborated": False,
                                        },
                                    )
                                )
                            else:
                                entities.append(
                                    (
                                        EntityType.IP,
                                        addr,
                                        {
                                            "source": "otx_pdns",
                                            "first": row.get("first"),
                                            "last": row.get("last"),
                                            "entity_disposition": "hunting_lead",
                                            "corroborated": False,
                                        },
                                    )
                                )
                                entities.append((EntityType.DOMAIN, host, {"source": "otx_pdns"}))
                            rels.append((EntityType.DOMAIN, host, RelationshipType.RESOLVES_TO, EntityType.IP, addr, {"via": "otx_pdns"}))
            except Exception:
                pass

        facts = [
            f"AlienVault OTX for {value}: {len(pulses)} pulse(s) ({len(unique_pulse_names)} unique), "
            f"{pdns_count} passive DNS record(s), pulse_cves={sorted(pulse_cves)}, "
            f"cooccurring_iocs={cooccurring_added}, pulses={pulse_names[:8]}."
        ]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={
                "value": value,
                "pulse_count": len(pulses),
                "unique_pulse_count": len(unique_pulse_names),
                "pulses": unique_pulse_names[:20],
                "adversaries": sorted(adversaries_seen),
                "pulse_cves": sorted(pulse_cves),
                "pdns_count": pdns_count,
            },
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"otx:{value}",
        )


class ShodanSearchConnector(BaseConnector):
    """Shodan API host & artifact search (requires SHODAN_API_KEY; unlocks favicon/SSL/C2 hunting)."""

    name = "shodan_api"
    supported_entity_types = (EntityType.IP, EntityType.FAVICON_HASH, EntityType.JA4_FINGERPRINT, EntityType.CERTIFICATE)
    is_external = True
    is_active = False
    min_interval_seconds = 1.2

    MAX_ARTIFACT_PIVOT_HOSTS = 250  # Global Cardinality Gate: reject generic default favicons/JARMs/certs
    MAX_SUBNET_ORB_NEIGHBORS = 15   # Strict /24 neighbor cap for ORB/relay clustering

    def __init__(self, api_key: str | None = None, max_artifact_pivot_hosts: int | None = None) -> None:
        super().__init__()
        self.api_key = api_key if api_key is not None else os.getenv("SHODAN_API_KEY", "")
        self.max_artifact_pivot_hosts = (
            self.MAX_ARTIFACT_PIVOT_HOSTS if max_artifact_pivot_hosts is None else max_artifact_pivot_hosts
        )

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not self.api_key:
            raise RuntimeError("SHODAN_API_KEY is required (https://account.shodan.io/).")

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []

        if entity_type == EntityType.IP:
            url = f"https://api.shodan.io/shodan/host/{quote(value)}?key={quote(self.api_key)}"
            resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
            resp.raise_for_status()
            data: dict[str, Any] = resp.json()
            ports = data.get("ports", [])
            asn = data.get("asn")
            org = data.get("org")
            jarm_list: list[str] = []
            tls_subjects: list[str] = []
            tls_issuers: list[str] = []
            http_titles: list[str] = []
            http_headers_chunks: list[str] = []
            ssh_banners: list[str] = []
            favicon_hashes: list[str] = []
            service_banners: list[dict[str, Any]] = []

            for item in data.get("data", [])[:10]:
                if not isinstance(item, dict):
                    continue
                port_num = item.get("port")
                raw_banner = str(item.get("data") or "").strip()
                product = str(item.get("product") or "")
                version = str(item.get("version") or "")
                if len(service_banners) < 5 and (raw_banner or product):
                    service_banners.append(
                        {
                            "port": port_num,
                            "transport": item.get("transport"),
                            "product": product,
                            "version": version,
                            "banner": raw_banner[:260],
                        }
                    )
                if (port_num == 22 or "ssh" in product.lower() or raw_banner.startswith("SSH-")) and raw_banner:
                    first_line = raw_banner.splitlines()[0].strip()
                    if first_line and first_line not in ssh_banners:
                        ssh_banners.append(first_line[:120])

                http_blk = item.get("http") or {}
                if isinstance(http_blk, dict):
                    title = str(http_blk.get("title") or "").strip()
                    if title and title not in http_titles:
                        http_titles.append(title[:120])
                    srv = str(http_blk.get("server") or "").strip()
                    if raw_banner.startswith("HTTP/"):
                        hdr_head = raw_banner.split("\r\n\r\n", 1)[0][:320]
                        if hdr_head:
                            http_headers_chunks.append(hdr_head)
                    elif srv:
                        http_headers_chunks.append(f"Server: {srv}")
                    fav = http_blk.get("favicon", {})
                    if isinstance(fav, dict) and fav.get("hash") is not None:
                        fhash = str(fav["hash"])
                        if fhash not in favicon_hashes:
                            favicon_hashes.append(fhash)
                        entities.append((EntityType.FAVICON_HASH, fhash, {"source": "shodan_api"}))
                        rels.append((EntityType.IP, value, RelationshipType.ASSOCIATED_WITH, EntityType.FAVICON_HASH, fhash, {"via": "http_favicon"}))

                ssl_blk = item.get("ssl") or {}
                if isinstance(ssl_blk, dict):
                    jarm = ssl_blk.get("jarm")
                    if jarm and jarm != "0" * 62:
                        jarm_s = str(jarm)
                        if jarm_s not in jarm_list:
                            jarm_list.append(jarm_s)
                        entities.append((EntityType.JA4_FINGERPRINT, jarm_s, {"kind": "jarm", "source": "shodan_api"}))
                        rels.append((EntityType.IP, value, RelationshipType.ASSOCIATED_WITH, EntityType.JA4_FINGERPRINT, jarm_s, {"via": "shodan_jarm"}))
                    cert_blk = ssl_blk.get("cert") or {}
                    subj_d = cert_blk.get("subject") if isinstance(cert_blk.get("subject"), dict) else {}
                    iss_d = cert_blk.get("issuer") if isinstance(cert_blk.get("issuer"), dict) else {}
                    subj_s = ", ".join(f"{k}={v}" for k, v in subj_d.items() if v)
                    iss_s = ", ".join(f"{k}={v}" for k, v in iss_d.items() if v)
                    if subj_s and subj_s not in tls_subjects:
                        tls_subjects.append(subj_s[:180])
                    if iss_s and iss_s not in tls_issuers:
                        tls_issuers.append(iss_s[:180])
                    fp256 = (cert_blk.get("fingerprint") or {}).get("sha256")
                    if fp256:
                        ckey = f"sha256:{fp256}"
                        entities.append((EntityType.CERTIFICATE, ckey, {"source": "shodan_api", "subject": subj_s, "issuer": iss_s}))
                        rels.append((EntityType.IP, value, RelationshipType.USES_CERTIFICATE, EntityType.CERTIFICATE, ckey, {"via": "shodan_ssl"}))

            ip_attrs: dict[str, Any] = {
                "shodan_ports": ports,
                "shodan_org": org,
                "org": org,
                "asn": str(asn) if asn else None,
                "hostnames": data.get("hostnames", []),
                "service_banners": service_banners,
            }
            if jarm_list:
                ip_attrs["jarm"] = jarm_list[0]
            if tls_subjects:
                ip_attrs["tls_subject"] = tls_subjects[0]
            if tls_issuers:
                ip_attrs["tls_issuer"] = tls_issuers[0]
            if http_titles:
                ip_attrs["http_title"] = http_titles[0]
            if http_headers_chunks:
                ip_attrs["http_headers"] = "\n".join(http_headers_chunks)[:600]
            if ssh_banners:
                ip_attrs["ssh_banner"] = ssh_banners[0]
            if favicon_hashes:
                ip_attrs["favicon_mmh3"] = favicon_hashes[0]

            entities.insert(0, (EntityType.IP, value, ip_attrs))
            if asn:
                entities.append((EntityType.ASN, str(asn), {"org": org}))
                rels.append((EntityType.IP, value, RelationshipType.HOSTED_ON_ASN, EntityType.ASN, str(asn), {"via": "shodan_api"}))

            # Strictly cardinality-gated /24 neighbor cluster check for ORB/VPN/management relays.
            # Guard: NEVER expand /24 neighbors on commercial multi-tenant VPS/cloud ASNs (e.g. Hetzner, AWS, DO)!
            orb_ports = [p for p in (4444, 8443, 1723) if p in ports]
            subnet_neighbors = 0
            vps_skipped = is_commercial_vps_asn(str(asn) if asn else None, str(org) if org else None)
            if orb_ports and value.count(".") == 3 and not vps_skipped:
                prefix_24 = ".".join(value.split(".")[:3]) + ".0/24"
                nb_q = f"net:{prefix_24} port:{orb_ports[0]}"
                try:
                    nb_r = requests.get(
                        f"https://api.shodan.io/shodan/host/search?key={quote(self.api_key)}&query={quote(nb_q)}",
                        headers={"User-Agent": USER_AGENT},
                        timeout=DEFAULT_TIMEOUT,
                    )
                    if nb_r.status_code == 200:
                        nb_data = nb_r.json()
                        nb_total = int(nb_data.get("total", 0))
                        if 1 < nb_total <= self.MAX_SUBNET_ORB_NEIGHBORS:
                            for nm in nb_data.get("matches", [])[: self.MAX_SUBNET_ORB_NEIGHBORS]:
                                nip = str(nm.get("ip_str", "")).strip()
                                if nip and nip != value:
                                    # Subnet neighbors start strictly as unverified hunting leads until corroborated!
                                    entities.append(
                                        (
                                            EntityType.IP,
                                            nip,
                                            {
                                                "source": "shodan_subnet_orb_neighbor",
                                                "subnet_24": prefix_24,
                                                "matched_port": orb_ports[0],
                                                "entity_disposition": "hunting_lead",
                                                "corroborated": False,
                                            },
                                        )
                                    )
                                    rels.append(
                                        (
                                            EntityType.IP,
                                            value,
                                            RelationshipType.ASSOCIATED_WITH,
                                            EntityType.IP,
                                            nip,
                                            {"via": f"shodan_subnet_port:{orb_ports[0]}", "hypothesis_lead": True},
                                        )
                                    )
                                    subnet_neighbors += 1
                except Exception:
                    pass

            nb_note = "skipped_commercial_vps" if (orb_ports and vps_skipped) else str(subnet_neighbors)
            fp_bits: list[str] = []
            if jarm_list:
                fp_bits.append(f"jarm={jarm_list[0]}")
            if tls_subjects:
                fp_bits.append(f"tls_subject={tls_subjects[0][:80]}")
            if http_titles:
                fp_bits.append(f"http_title={http_titles[0][:60]!r}")
            if ssh_banners:
                fp_bits.append(f"ssh={ssh_banners[0][:60]!r}")
            if favicon_hashes:
                fp_bits.append(f"favicon_mmh3={favicon_hashes[0]}")
            fp_str = (", " + ", ".join(fp_bits)) if fp_bits else ""
            facts = [f"Shodan host {value}: org={org}, asn={asn}, ports={ports[:15]}{fp_str}, /24_orb_neighbors={nb_note}."]
            return ConnectorResult(
                source_name=self.name,
                query_ref=f"https://api.shodan.io/shodan/host/{value}",
                raw_payload={
                    "ip": value,
                    "org": org,
                    "asn": asn,
                    "ports": ports,
                    "jarm": jarm_list[:3],
                    "tls_subjects": tls_subjects[:3],
                    "tls_issuers": tls_issuers[:3],
                    "http_titles": http_titles[:3],
                    "ssh_banners": ssh_banners[:3],
                    "favicon_hashes": favicon_hashes[:3],
                    "service_banners": service_banners,
                    "subnet_neighbors": subnet_neighbors,
                },
                entities=entities,
                relationships=rels,
                facts=facts,
                root_origin_id=f"shodan_host:{value}",
            )

        # Artifact search (favicon hash, JARM, or SSL cert SHA-256) with Global Cardinality Gate
        if entity_type == EntityType.FAVICON_HASH:
            query = f"http.favicon.hash:{value}"
        elif entity_type == EntityType.CERTIFICATE:
            clean_fp = value.split(":", 1)[1] if ":" in value else value
            query = f"ssl.cert.fingerprint:{clean_fp}"
        else:
            query = f"ssl.jarm:{value}"
        url = f"https://api.shodan.io/shodan/host/search?key={quote(self.api_key)}&query={quote(query)}"
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data = resp.json()
        matches = data.get("matches", [])
        total = int(data.get("total", len(matches)))
        if total > self.max_artifact_pivot_hosts:
            facts = [
                f"Shodan search '{query}' matched {total} hosts globally (exceeds cardinality gate "
                f"{self.max_artifact_pivot_hosts}); skipped host ingestion to prevent false clustering "
                f"on generic/default infrastructure artifact."
            ]
            return ConnectorResult(
                source_name=self.name,
                query_ref=f"https://api.shodan.io/shodan/host/search?query={query}",
                raw_payload={"query": query, "total": total, "cardinality_gated": True},
                entities=[(entity_type, value, {"global_cardinality": total, "generic_artifact_noise": True})],
                relationships=[],
                facts=facts,
                root_origin_id=f"shodan_search:{query}",
            )
        for m in matches[:20]:
            ip_str = m.get("ip_str")
            if ip_str:
                entities.append((EntityType.IP, str(ip_str), {"shodan_org": m.get("org"), "shodan_port": m.get("port")}))
                rels.append((EntityType.IP, str(ip_str), RelationshipType.ASSOCIATED_WITH, entity_type, value, {"via": "shodan_search"}))
        facts = [f"Shodan search '{query}' returned {total} host(s) (ingested {len(entities)})."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=f"https://api.shodan.io/shodan/host/search?query={query}",
            raw_payload={"query": query, "total": total},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"shodan_search:{query}",
        )


class CensysSearchConnector(BaseConnector):
    """Censys Search v2 host enrichment (free tier 250 req/mo via CENSYS_API_ID + CENSYS_API_SECRET)."""

    name = "censys_v2"
    supported_entity_types = (EntityType.IP,)
    is_external = True
    is_active = False
    min_interval_seconds = 1.5

    def __init__(self, api_id: str | None = None, api_secret: str | None = None) -> None:
        super().__init__()
        self.api_id = api_id if api_id is not None else os.getenv("CENSYS_API_ID", "")
        self.api_secret = api_secret if api_secret is not None else os.getenv("CENSYS_API_SECRET", "")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if not (self.api_id and self.api_secret):
            raise RuntimeError("CENSYS_API_ID and CENSYS_API_SECRET are required.")
        url = f"https://search.censys.io/api/v2/hosts/{quote(value)}"
        resp = requests.get(url, auth=(self.api_id, self.api_secret), headers={"User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
        if resp.status_code in (401, 403):
            return ConnectorResult(
                source_name=self.name,
                query_ref=url,
                raw_payload={"status": resp.status_code, "ip": value, "detail": "Censys v2 API access denied"},
                entities=[],
                relationships=[],
                facts=[f"Censys Search v2 returned HTTP {resp.status_code} for {value} (check account tier or API access)."],
                root_origin_id=f"censys:{value}",
            )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json().get("result", {})
        services = data.get("services", [])
        ports = sorted({s.get("port") for s in services if isinstance(s, dict) and s.get("port")})
        asn = (data.get("autonomous_system") or {}).get("asn")
        entities: list[tuple[EntityType, str, dict[str, Any]]] = [
            (EntityType.IP, value, {"censys_ports": ports, "censys_services_count": len(services)})
        ]
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        if asn:
            entities.append((EntityType.ASN, f"AS{asn}", {"name": (data.get("autonomous_system") or {}).get("name")}))
            rels.append((EntityType.IP, value, RelationshipType.HOSTED_ON_ASN, EntityType.ASN, f"AS{asn}", {"via": "censys"}))
        facts = [f"Censys host {value}: ports={ports[:15]}, services={len(services)}, asn=AS{asn}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={"ip": value, "ports": ports, "asn": asn},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"censys:{value}",
        )


def build_all_configured_connectors() -> list[BaseConnector]:
    """Build Tier-0 Keyless + every Tier-1/Tier-2 connector whose API key is configured in env."""
    from .keyless_osint import build_default_keyless_connectors

    connectors: list[BaseConnector] = list(build_default_keyless_connectors())
    connectors.append(RansomwareLiveConnector())
    connectors.append(NVD2Connector())

    if os.getenv("ABUSECH_AUTH_KEY", "").strip():
        connectors.append(ThreatFoxConnector())
        connectors.append(MalwareBazaarConnector())
        connectors.append(URLhausConnector())
    if os.getenv("VT_API_KEY", "").strip():
        connectors.append(VirusTotalPassiveConnector())
    if os.getenv("VALIDIN_API_KEY", "").strip():
        connectors.append(ValidinPassiveDNSConnector())
    if os.getenv("OTX_API_KEY", "").strip():
        connectors.append(AlienVaultOTXConnector())
    if os.getenv("SHODAN_API_KEY", "").strip():
        connectors.append(ShodanSearchConnector())
    if os.getenv("CENSYS_API_ID", "").strip() and os.getenv("CENSYS_API_SECRET", "").strip():
        connectors.append(CensysSearchConnector())
    return connectors
