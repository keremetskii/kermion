"""Tier-0 Truly Keyless Passive OSINT Connectors (Verified 2025-2026 Endpoints).

Zero paid API keys required out of the box:
- Shodan InternetDB: https://internetdb.shodan.io/{ip}
- crt.sh CT Logs: https://crt.sh/?q=%25.{domain}&output=json
- ICANN RDAP: https://rdap.org/{domain|ip|autnum}/{value}
- RIPEstat Data API (replaces permanently shut down BGPView): https://stat.ripe.net/data/...
- Cloudflare DNS-over-HTTPS: https://cloudflare-dns.com/dns-query
- urlscan.io Public Search: https://urlscan.io/api/v1/search/
- FIRST EPSS + CISA KEV: https://api.first.org/data/v1/epss?cve={cve}
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import requests

from ..models import ConnectorResult, EntityType, RelationshipType
from .base import BaseConnector


USER_AGENT = "Kermion-CTI/0.1.0 (defensive-cti-research; apache-2.0)"
DEFAULT_TIMEOUT = 15

_TWO_PART_PUBLIC_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp", "com.br", "com.cn", "com.tw", "com.hk",
    "co.kr", "co.in", "co.nz", "co.za", "com.mx", "com.tr", "com.ua",
    "com.pl", "com.sg", "com.my", "com.ar", "co.il", "co.id",
}


def extract_apex_domain(domain: str) -> str:
    """Extract registrable apex domain (e.g., `lc.bonus202.org` -> `bonus202.org`) for RDAP/SPF/NS pivots."""
    labels = [p for p in domain.lower().strip().rstrip(".").split(".") if p]
    if len(labels) <= 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in _TWO_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


class ShodanInternetDBConnector(BaseConnector):
    """Keyless IP enrichment: open ports, hostnames, CPEs, tags, known CVEs."""

    name = "shodan_internetdb"
    supported_entity_types = (EntityType.IP,)
    is_external = True
    is_active = False
    min_interval_seconds = 1.0  # polite 1 req/s pacing

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        url = f"https://internetdb.shodan.io/{quote(value)}"
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
        if resp.status_code == 404:
            return ConnectorResult(
                source_name=self.name,
                query_ref=url,
                raw_payload={"status": 404, "ip": value, "detail": "No InternetDB record"},
                facts=[f"Shodan InternetDB has no indexed open-port record for {value}."],
            )
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []

        ports = data.get("ports", [])
        tags = data.get("tags", [])
        hostnames = data.get("hostnames", [])
        entities.append((EntityType.IP, value, {"open_ports": ports, "tags": tags, "hostnames": hostnames}))

        for host in hostnames[:20]:
            entities.append((EntityType.DOMAIN, host, {"source": self.name}))
            rels.append((EntityType.DOMAIN, host, RelationshipType.RESOLVES_TO, EntityType.IP, value, {}))

        for cpe in data.get("cpes", []):
            entities.append((EntityType.CPE, cpe, {"source": self.name}))
            rels.append((EntityType.IP, value, RelationshipType.EXPOSES_CPE, EntityType.CPE, cpe, {}))

        for cve in data.get("vulns", []):
            entities.append((EntityType.CVE, cve, {"source": self.name}))
            rels.append((EntityType.IP, value, RelationshipType.AFFECTED_BY_CVE, EntityType.CVE, cve, {}))

        facts = [
            f"InternetDB for {value}: ports={ports}, tags={tags}, hostnames={len(hostnames)}, cves={len(data.get('vulns', []))}."
        ]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload=data,
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"shodan_internetdb:{value}",
        )


class CrtShConnector(BaseConnector):
    """Keyless Certificate Transparency log pivoting (subdomains, SANs, issuers)."""

    name = "crt_sh"
    supported_entity_types = (EntityType.DOMAIN,)
    is_external = True
    is_active = False
    min_interval_seconds = 3.0  # polite crt.sh pacing

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        url = f"https://crt.sh/?q=%25.{quote(value)}&output=json"
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=25)
        resp.raise_for_status()
        rows: list[dict[str, Any]] = resp.json() if resp.text.strip() else []

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        seen_subdomains: set[str] = set()
        seen_certs: set[str] = set()

        for entry in rows[:150]:
            issuer = str(entry.get("issuer_name", ""))
            cert_id = str(entry.get("id", ""))
            names_raw = str(entry.get("name_value", ""))
            sans = [n.strip().lower().lstrip("*.") for n in names_raw.splitlines() if n.strip()]

            if cert_id and cert_id not in seen_certs and len(seen_certs) < 15:
                seen_certs.add(cert_id)
                cert_key = f"crtsh:{cert_id}"
                entities.append(
                    (
                        EntityType.CERTIFICATE,
                        cert_key,
                        {
                            "issuer": issuer,
                            "not_before": entry.get("not_before"),
                            "not_after": entry.get("not_after"),
                            "san_count": len(sans),
                        },
                    )
                )
                rels.append((EntityType.DOMAIN, value, RelationshipType.USES_CERTIFICATE, EntityType.CERTIFICATE, cert_key, {}))

            for san in sans:
                if san and san != value and san not in seen_subdomains and len(seen_subdomains) < 40:
                    seen_subdomains.add(san)
                    entities.append((EntityType.DOMAIN, san, {"discovered_via": "crt_sh_san"}))
                    rels.append((EntityType.DOMAIN, value, RelationshipType.HAS_SUBDOMAIN, EntityType.DOMAIN, san, {}))

        facts = [
            f"crt.sh returned {len(rows)} CT entries for {value}: extracted {len(seen_subdomains)} unique SAN/subdomains and {len(seen_certs)} certificates."
        ]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={"domain": value, "total_entries": len(rows), "sample": rows[:25]},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"ct_logs:{value}",
        )


class RDAPConnector(BaseConnector):
    """Keyless ICANN RDAP domain/IP/ASN metadata (registration dates, registrar, NS, abuse@)."""

    name = "rdap"
    supported_entity_types = (EntityType.DOMAIN, EntityType.IP, EntityType.ASN)
    is_external = True
    is_active = False
    min_interval_seconds = 1.0

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        query_domain = value
        if entity_type == EntityType.DOMAIN:
            query_domain = extract_apex_domain(value)
            url = f"https://rdap.org/domain/{quote(query_domain)}"
        elif entity_type == EntityType.IP:
            url = f"https://rdap.org/ip/{quote(value)}"
        else:
            asn_num = value.upper().removeprefix("AS")
            url = f"https://rdap.org/autnum/{quote(asn_num)}"

        resp = requests.get(url, headers={"User-Agent": USER_AGENT, "Accept": "application/rdap+json"}, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []

        events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events", []) if isinstance(e, dict)}
        nameservers = [
            str(ns.get("ldhName", "")).lower().rstrip(".")
            for ns in data.get("nameservers", [])
            if isinstance(ns, dict) and ns.get("ldhName")
        ]

        # Extract abuse email(s) from vCard arrays if present
        abuse_emails: list[str] = []
        for ent in data.get("entities", []):
            vcard = ent.get("vcardArray", [])
            if isinstance(vcard, list) and len(vcard) == 2 and isinstance(vcard[1], list):
                for prop in vcard[1]:
                    if isinstance(prop, list) and len(prop) >= 4 and prop[0] == "email":
                        abuse_emails.append(str(prop[3]).lower())

        meta = {
            "rdap_registration": events.get("registration"),
            "rdap_last_changed": events.get("last changed"),
            "rdap_expiration": events.get("expiration"),
            "nameservers": nameservers,
            "abuse_emails": sorted(set(abuse_emails)),
            "rdap_name": data.get("name"),
            "rdap_country": data.get("country"),
            "rdap_apex_domain": query_domain if entity_type == EntityType.DOMAIN else None,
        }
        target_val = query_domain if entity_type == EntityType.DOMAIN else value
        entities.append((entity_type, target_val, meta))
        if entity_type == EntityType.DOMAIN and query_domain != value:
            rels.append((EntityType.DOMAIN, query_domain, RelationshipType.HAS_SUBDOMAIN, EntityType.DOMAIN, value, {"via": "rdap_apex"}))
        for em in set(abuse_emails):
            entities.append((EntityType.EMAIL, em, {"role": "rdap_contact"}))
            rels.append((entity_type, target_val, RelationshipType.ASSOCIATED_WITH, EntityType.EMAIL, em, {"role": "rdap_contact"}))

        facts = [
            f"RDAP for {target_val}: registered={events.get('registration')}, NS={nameservers[:4]}, contacts={abuse_emails[:3]}."
        ]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload=data,
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"icann_rdap:{entity_type.value}:{target_val}",
        )


class RIPEstatConnector(BaseConnector):
    """Keyless BGP/ASN/prefix intelligence via RIPEstat (replaces shut-down BGPView)."""

    name = "ripestat"
    supported_entity_types = (EntityType.IP,)
    is_external = True
    is_active = False
    min_interval_seconds = 0.5

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        url = f"https://stat.ripe.net/data/network-info/data.json?resource={quote(value)}"
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()

        payload = data.get("data", {})
        asns = [f"AS{a}" for a in payload.get("asns", [])]
        prefix = payload.get("prefix")

        entities: list[tuple[EntityType, str, dict[str, Any]]] = [
            (EntityType.IP, value, {"bgp_prefix": prefix, "asns": asns})
        ]
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        for asn in asns:
            entities.append((EntityType.ASN, asn, {"announced_prefix": prefix}))
            rels.append((EntityType.IP, value, RelationshipType.HOSTED_ON_ASN, EntityType.ASN, asn, {"prefix": prefix}))

        facts = [f"RIPEstat for {value}: prefix={prefix}, originating ASNs={asns}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload=data,
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"ripestat:{value}",
        )


class DoHConnector(BaseConnector):
    """Keyless passive-safe DNS-over-HTTPS lookup (A, MX, TXT/SPF, NS) via Cloudflare DoH."""

    name = "doh"
    supported_entity_types = (EntityType.DOMAIN,)
    is_external = True
    is_active = False
    min_interval_seconds = 0.25

    SPF_IP_RE = re.compile(r"ip4:([0-9./]+)")

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        records: dict[str, list[str]] = {}
        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []

        for rtype in ("A", "NS", "MX", "TXT"):
            url = f"https://cloudflare-dns.com/dns-query?name={quote(value)}&type={rtype}"
            resp = requests.get(
                url,
                headers={"Accept": "application/dns-json", "User-Agent": USER_AGENT},
                timeout=DEFAULT_TIMEOUT,
            )
            resp.raise_for_status()
            ans = resp.json().get("Answer", [])
            vals = [str(a.get("data", "")).strip('"') for a in ans if isinstance(a, dict) and a.get("data")]
            records[rtype] = vals

        for ip in records.get("A", []):
            entities.append((EntityType.IP, ip, {"resolved_from": value}))
            rels.append((EntityType.DOMAIN, value, RelationshipType.RESOLVES_TO, EntityType.IP, ip, {"rrtype": "A"}))

        ns_clean = [ns.lower().rstrip(".") for ns in records.get("NS", [])]
        entities.append((EntityType.DOMAIN, value, {"nameservers": ns_clean, "mx": records.get("MX", [])}))

        # If target is a subdomain (e.g. lc.bonus202.org), surface parent apex domain for RDAP/SPF/CT pivoting!
        apex = extract_apex_domain(value)
        if apex and apex != value.lower():
            entities.append((EntityType.DOMAIN, apex, {"discovered_via": "parent_apex_of_subdomain"}))
            rels.append((EntityType.DOMAIN, apex, RelationshipType.HAS_SUBDOMAIN, EntityType.DOMAIN, value, {"via": "dns_hierarchy"}))

        # Origin IP leak check inside SPF TXT records
        spf_ips: list[str] = []
        for txt in records.get("TXT", []):
            if "v=spf1" in txt.lower():
                for m in self.SPF_IP_RE.findall(txt):
                    ip_only = m.split("/")[0]
                    spf_ips.append(ip_only)
                    entities.append((EntityType.IP, ip_only, {"origin_leak_hint": "spf_txt"}))
                    rels.append((EntityType.DOMAIN, value, RelationshipType.ASSOCIATED_WITH, EntityType.IP, ip_only, {"via": "spf_ip4"}))

        facts = [
            f"DoH for {value}: A={records.get('A', [])}, NS={ns_clean}, MX={records.get('MX', [])[:3]}, SPF_IPs={spf_ips}."
        ]
        return ConnectorResult(
            source_name=self.name,
            query_ref=f"https://cloudflare-dns.com/dns-query?name={value}&type=A,NS,MX,TXT",
            raw_payload={"domain": value, "records": records},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"dns:{value}",
        )


class UrlscanSearchConnector(BaseConnector):
    """Passive urlscan.io historical search (supports keyless or optional URLSCAN_API_KEY + favicon pivoting)."""

    name = "urlscan"
    supported_entity_types = (EntityType.DOMAIN, EntityType.IP, EntityType.FAVICON_HASH)
    is_external = True
    is_active = False
    min_interval_seconds = 1.5

    def __init__(self, api_key: str | None = None) -> None:
        super().__init__()
        import os

        self.api_key = api_key if api_key is not None else os.getenv("URLSCAN_API_KEY", "")

    def supports(self, entity_type: EntityType) -> bool:
        if entity_type == EntityType.FAVICON_HASH and not self.api_key:
            return False
        return super().supports(entity_type)

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        if entity_type == EntityType.DOMAIN:
            q = f"domain:{value}"
        elif entity_type == EntityType.IP:
            q = f"ip:{value}"
        else:
            q = f"page.favicon.hash:{value}"
        url = f"https://urlscan.io/api/v1/search/?q={quote(q)}&size=15"
        headers = {"User-Agent": USER_AGENT}
        if self.api_key:
            headers["API-Key"] = self.api_key
        resp = requests.get(url, headers=headers, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()

        results = data.get("results", [])
        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []

        for item in results[:15]:
            page = item.get("page", {})
            dom = page.get("domain")
            ip = page.get("ip")
            asn = page.get("asn")
            title = page.get("title")
            if dom:
                entities.append((EntityType.DOMAIN, dom, {"urlscan_title": title}))
            if ip:
                entities.append((EntityType.IP, ip, {"urlscan_server": page.get("server")}))
            if dom and ip:
                rels.append((EntityType.DOMAIN, dom, RelationshipType.RESOLVES_TO, EntityType.IP, ip, {"via": "urlscan"}))
            if ip and asn:
                entities.append((EntityType.ASN, str(asn), {"asnname": page.get("asnname")}))
                rels.append((EntityType.IP, ip, RelationshipType.HOSTED_ON_ASN, EntityType.ASN, str(asn), {}))

        facts = [f"urlscan.io passive index returned {len(results)} historical scan(s) for {q}."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload={"query": q, "total": data.get("total", 0), "sample_count": len(results)},
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=f"urlscan:{q}",
        )


class CISAKEVConnector(BaseConnector):
    """Keyless official CISA Known Exploited Vulnerabilities (KEV) catalog lookup (in-memory cached)."""

    name = "cisa_kev"
    supported_entity_types = (EntityType.CVE,)
    is_external = True
    is_active = False
    min_interval_seconds = 0.2
    KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"

    def __init__(self) -> None:
        super().__init__()
        self._kev_index: dict[str, dict[str, Any]] | None = None

    def _ensure_loaded(self) -> dict[str, dict[str, Any]]:
        if self._kev_index is None:
            resp = requests.get(self.KEV_URL, headers={"User-Agent": USER_AGENT}, timeout=20)
            resp.raise_for_status()
            data = resp.json()
            self._kev_index = {
                str(v.get("cveID", "")).upper(): v
                for v in data.get("vulnerabilities", [])
                if isinstance(v, dict) and v.get("cveID")
            }
        return self._kev_index

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        cve = value.upper()
        index = self._ensure_loaded()
        hit = index.get(cve)
        in_kev = hit is not None
        attrs: dict[str, Any] = {"in_cisa_kev": in_kev}
        if hit:
            attrs["kev_vendor"] = hit.get("vendorProject")
            attrs["kev_product"] = hit.get("product")
            attrs["kev_vuln_name"] = hit.get("vulnerabilityName")
            attrs["kev_date_added"] = hit.get("dateAdded")
            attrs["kev_due_date"] = hit.get("dueDate")
            attrs["kev_ransomware_use"] = hit.get("knownRansomwareCampaignUse")
            attrs["kev_cwes"] = list(hit.get("cwes") or [])
            attrs["kev_short_description"] = str(hit.get("shortDescription") or "")[:360]
            attrs["kev_required_action"] = str(hit.get("requiredAction") or "")[:240]
            attrs["kev_notes"] = str(hit.get("notes") or "")[:360]
        if in_kev:
            cwe_bit = f", cwes={attrs['kev_cwes']}" if attrs.get("kev_cwes") else ""
            due_bit = f", due={attrs['kev_due_date']}" if attrs.get("kev_due_date") else ""
            desc_bit = f", summary={attrs['kev_short_description'][:180]}" if attrs.get("kev_short_description") else ""
            notes_bit = f", refs={attrs['kev_notes'][:180]}" if attrs.get("kev_notes") else ""
            facts = [
                f"CISA KEV HIT for {cve}: vendor={attrs.get('kev_vendor')}, product={attrs.get('kev_product')}, "
                f"date_added={attrs.get('kev_date_added')}{due_bit}, ransomware={attrs.get('kev_ransomware_use')}"
                f"{cwe_bit}{desc_bit}{notes_bit}."
            ]
        else:
            facts = [f"{cve} is not currently listed in CISA KEV."]
        return ConnectorResult(
            source_name=self.name,
            query_ref=f"{self.KEV_URL}#{cve}",
            raw_payload=hit or {"cveID": cve, "in_cisa_kev": False},
            entities=[(EntityType.CVE, cve, attrs)],
            relationships=[],
            facts=facts,
            root_origin_id=f"cisa_kev:{cve}",
        )


class KEVEPSSConnector(BaseConnector):
    """Keyless Exploitation-First CVE enrichment via FIRST EPSS API."""

    name = "first_epss"
    supported_entity_types = (EntityType.CVE,)
    is_external = True
    is_active = False
    min_interval_seconds = 0.2

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        cve = value.upper()
        url = f"https://api.first.org/data/v1/epss?cve={quote(cve)}"
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=DEFAULT_TIMEOUT)
        resp.raise_for_status()
        data: dict[str, Any] = resp.json()
        rows = data.get("data", [])
        epss_score = float(rows[0]["epss"]) if rows else None
        percentile = float(rows[0]["percentile"]) if rows else None

        entities = [
            (
                EntityType.CVE,
                cve,
                {"epss": epss_score, "epss_percentile": percentile},
            )
        ]
        facts = [
            f"FIRST EPSS for {cve}: epss={epss_score}, percentile={percentile}."
            if epss_score is not None
            else f"No FIRST EPSS score found for {cve}."
        ]
        return ConnectorResult(
            source_name=self.name,
            query_ref=url,
            raw_payload=data,
            entities=entities,
            relationships=[],
            facts=facts,
            root_origin_id=f"first_epss:{cve}",
        )


def build_default_keyless_connectors() -> list[BaseConnector]:
    """Return the Tier-0 Keyless passive connector bundle (zero API keys needed)."""
    return [
        DoHConnector(),
        RDAPConnector(),
        RIPEstatConnector(),
        ShodanInternetDBConnector(),
        CrtShConnector(),
        UrlscanSearchConnector(),
        KEVEPSSConnector(),
        CISAKEVConnector(),
    ]
