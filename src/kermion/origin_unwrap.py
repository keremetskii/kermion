"""5-Signal Origin IP Unwrap Orchestrator Behind Cloudflare / CDNs + Pure-Python Favicon mmh3.

When Pivot Hygiene intercepts a CDN edge IP (Cloudflare, Fastly, Akamai), raw reverse-IP
pivoting is blocked and Kermion executes multi-signal origin triangulation:
  1. CT SAN non-proxied subdomain leakage (`origin.`, `direct.`, `mail.`, `cpanel.`, `dev.`, `ftp.`)
  2. SPF `ip4:` and MX mail-server subnet leakage
  3. Historical passive DNS / urlscan pre-CDN A-records
  4. Favicon MurmurHash3 (`mmh3`) + HTML/DOM hash matches outside CDN ASNs
  5. Direct-IP TLS certificate serial / CN / JA4X matches
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import re
from typing import Any

from .hygiene import PivotHygieneEngine
from .models import EntityType, HygieneAction


ORIGIN_SUBDOMAIN_HINTS = (
    "origin",
    "direct",
    "direct-connect",
    "mail",
    "smtp",
    "webmail",
    "cpanel",
    "whm",
    "ftp",
    "dev",
    "staging",
    "stage",
    "admin",
    "panel",
    "api-origin",
    "backend",
)

SPF_IP4_RE = re.compile(r"ip4:([0-9]{1,3}(?:\.[0-9]{1,3}){3})(?:/\d+)?")


def murmurhash3_32_signed(data: bytes, seed: int = 0) -> int:
    """Pure-Python 32-bit signed MurmurHash3 matching Shodan's `http.favicon.hash`."""
    c1 = 0xCC9E2D51
    c2 = 0x1B873593
    length = len(data)
    h1 = seed & 0xFFFFFFFF
    nblocks = length // 4

    for i in range(nblocks):
        k1 = int.from_bytes(data[i * 4 : (i + 1) * 4], "little")
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF

    tail = data[nblocks * 4 :]
    k1 = 0
    if len(tail) == 3:
        k1 ^= tail[2] << 16
    if len(tail) >= 2:
        k1 ^= tail[1] << 8
    if len(tail) >= 1:
        k1 ^= tail[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    # Convert uint32 -> signed int32 (Shodan convention)
    if h1 >= 0x80000000:
        h1 -= 0x100000000
    return h1


def compute_shodan_favicon_hash(favicon_bytes: bytes) -> int:
    """Compute exact Shodan `http.favicon.hash` (base64 w/ 76-col newlines -> mmh3_32)."""
    b64 = base64.encodebytes(favicon_bytes)  # includes standard 76-char '\n' wrapping like codecs.encode(..., 'base64')
    return murmurhash3_32_signed(b64)


@dataclass
class OriginCandidate:
    ip: str
    score: int
    signals: list[str] = field(default_factory=list)
    hygiene_status: str = "allow"
    corroborated_signal_count: int = 0


@dataclass
class OriginUnwrapReport:
    target_domain: str
    cdn_detected: bool
    cdn_provider: str | None
    origin_subdomain_leads: list[str]
    candidates: list[OriginCandidate]
    recommended_queries: list[str]


class OriginIPUnwrapper:
    """Deterministic 5-signal origin IP triangulator guarded by Pivot Hygiene."""

    SIGNAL_WEIGHTS = {
        "spf_txt_leak": 35,
        "ct_san_origin_subdomain": 30,
        "historical_pdns_pre_cdn": 30,
        "favicon_mmh3_match": 40,
        "tls_cert_direct_ip": 45,
        "mx_subnet_overlap": 20,
    }

    def __init__(self, hygiene: PivotHygieneEngine | None = None) -> None:
        self.hygiene = hygiene or PivotHygieneEngine()

    def analyze(
        self,
        domain: str,
        current_a_records: list[str] | None = None,
        spf_txt_records: list[str] | None = None,
        ct_sans: list[str] | None = None,
        subdomain_resolutions: dict[str, list[str]] | None = None,
        historical_ips: list[str] | None = None,
        favicon_match_ips: list[str] | None = None,
        cert_direct_ips: list[str] | None = None,
        mx_ips: list[str] | None = None,
        favicon_hash: int | None = None,
    ) -> OriginUnwrapReport:
        cdn_detected = False
        cdn_provider: str | None = None
        for ip in current_a_records or []:
            v = self.hygiene.evaluate(EntityType.IP, ip)
            if v.action == HygieneAction.REROUTE and v.category.startswith("cdn_"):
                cdn_detected = True
                cdn_provider = v.category

        # 1. Spot likely non-proxied origin subdomains in CT SANs
        origin_subdomains: list[str] = []
        for san in ct_sans or []:
            low = san.lower().strip().lstrip("*.")
            prefix = low.split(".")[0] if "." in low else low
            if any(prefix == h or prefix.startswith(f"{h}-") or prefix.endswith(f"-{h}") for h in ORIGIN_SUBDOMAIN_HINTS):
                if low not in origin_subdomains:
                    origin_subdomains.append(low)

        # Accumulate signals per IP (strictly excluding CDN / RFC1918 / Sinkhole IPs!)
        bucket: dict[str, set[str]] = {}

        def _add_signal(ip: str, sig: str) -> None:
            v = self.hygiene.evaluate(EntityType.IP, ip)
            if v.action != HygieneAction.ALLOW:
                return
            bucket.setdefault(ip, set()).add(sig)

        # Signal 1: Origin subdomains resolving to clean non-CDN IP
        for sub, ips in (subdomain_resolutions or {}).items():
            if sub.lower().lstrip("*.") in origin_subdomains:
                for ip in ips:
                    _add_signal(ip, "ct_san_origin_subdomain")

        # Signal 2: SPF TXT ip4 leaks
        for txt in spf_txt_records or []:
            for ip in SPF_IP4_RE.findall(txt):
                _add_signal(ip, "spf_txt_leak")

        # Signal 3: Historical passive DNS / urlscan pre-CDN IPs
        for ip in historical_ips or []:
            _add_signal(ip, "historical_pdns_pre_cdn")

        # Signal 4: Favicon MurmurHash3 hits outside CDN ASNs
        for ip in favicon_match_ips or []:
            _add_signal(ip, "favicon_mmh3_match")

        # Signal 5: Direct-IP TLS leaf cert serial / CN hits
        for ip in cert_direct_ips or []:
            _add_signal(ip, "tls_cert_direct_ip")

        # Auxiliary: MX host IPs
        for ip in mx_ips or []:
            _add_signal(ip, "mx_subnet_overlap")

        candidates: list[OriginCandidate] = []
        for ip, sigs in bucket.items():
            raw_score = sum(self.SIGNAL_WEIGHTS.get(s, 15) for s in sigs)
            # Bonus for multi-signal corroboration (Kermion triangulation!)
            if len(sigs) >= 2:
                raw_score += 15
            candidates.append(
                OriginCandidate(
                    ip=ip,
                    score=min(100, raw_score),
                    signals=sorted(sigs),
                    corroborated_signal_count=len(sigs),
                )
            )
        candidates.sort(key=lambda c: (-c.score, -c.corroborated_signal_count, c.ip))

        queries = [
            f'Shodan/Censys TLS CN: ssl.cert.subject.cn:"{domain}" -asn:AS13335',
            f"CT Log SAN hunting: https://crt.sh/?q=%25.{domain}&output=json",
        ]
        if favicon_hash is not None:
            queries.append(f"Shodan Favicon Pivot: http.favicon.hash:{favicon_hash} -asn:AS13335")

        return OriginUnwrapReport(
            target_domain=domain,
            cdn_detected=cdn_detected,
            cdn_provider=cdn_provider,
            origin_subdomain_leads=origin_subdomains,
            candidates=candidates,
            recommended_queries=queries,
        )
