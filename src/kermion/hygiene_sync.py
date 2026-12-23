"""Live Pivot Hygiene Feed Syncer (CDN CIDRs, Spamhaus DROP JSON, bgp.tools, MISP Warninglists).

Supports both offline directory ingestion (zero network, instant testing) and live HTTPS
sync from official 2025-2026 keyless vendor endpoints.
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

import requests

from .hygiene import PivotHygieneEngine


OFFICIAL_HYGIENE_FEEDS = {
    "cloudflare_v4": "https://www.cloudflare.com/ips-v4",
    "fastly": "https://api.fastly.com/public-ip-list",
    "aws": "https://ip-ranges.amazonaws.com/ip-ranges.json",
    "gcp": "https://www.gstatic.com/ipranges/cloud.json",
    "spamhaus_drop_v4": "https://www.spamhaus.org/drop/drop_v4.json",
    "spamhaus_asndrop": "https://www.spamhaus.org/drop/asndrop.json",
}

SYNC_USER_AGENT = "Kermion-CTI/0.1.0 (hygiene-sync; apache-2.0)"


class HygieneFeedSyncer:
    """Parses vendor IP range lists, Spamhaus DROP JSON & MISP warninglists into PivotHygieneEngine."""

    def __init__(self, hygiene: PivotHygieneEngine) -> None:
        self.hygiene = hygiene
        self.malicious_drop_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        self.malicious_drop_asns: set[str] = set()

    def load_cloudflare_text(self, text: str) -> int:
        count = 0
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln or ln.startswith("#"):
                continue
            self.hygiene._cdn_networks.append(("cdn_cloudflare_synced", ipaddress.ip_network(ln, strict=False)))
            count += 1
        return count

    def load_fastly_json(self, data: dict[str, Any]) -> int:
        count = 0
        for cidr in data.get("addresses", []) + data.get("ipv6_addresses", []):
            self.hygiene._cdn_networks.append(("cdn_fastly_synced", ipaddress.ip_network(cidr, strict=False)))
            count += 1
        return count

    def load_aws_json(self, data: dict[str, Any], service_filter: set[str] | None = None) -> int:
        allowed = service_filter or {"CLOUDFRONT", "EC2", "S3"}
        count = 0
        for pref in data.get("prefixes", []):
            svc = str(pref.get("service", "")).upper()
            if svc in allowed and pref.get("ip_prefix"):
                self.hygiene._cdn_networks.append(
                    (f"cloud_aws_{svc.lower()}", ipaddress.ip_network(pref["ip_prefix"], strict=False))
                )
                count += 1
        return count

    def load_spamhaus_drop_jsonl(self, text: str) -> int:
        """Parse Spamhaus DROP JSON lines (post-eDROP merger format `drop_v4.json`)."""
        count = 0
        for ln in text.splitlines():
            ln = ln.strip()
            if not ln:
                continue
            obj = json.loads(ln)
            if "cidr" in obj:
                self.malicious_drop_cidrs.append(ipaddress.ip_network(obj["cidr"], strict=False))
                count += 1
            elif "asn" in obj:
                self.malicious_drop_asns.add(f"AS{obj['asn']}")
                count += 1
        return count

    def is_spamhaus_drop_ip(self, ip_str: str) -> bool:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return False
        return any(ip_obj in net for net in self.malicious_drop_cidrs)

    def load_misp_warninglists_dir(self, root_dir: str | Path) -> int:
        total = 0
        for p in Path(root_dir).rglob("list.json"):
            total += self.hygiene.load_misp_warninglist_json(p)
        return total

    def sync_live_all(self, timeout: int = 20) -> dict[str, int]:
        """Fetch live keyless feeds (requires network access)."""
        stats: dict[str, int] = {}
        headers = {"User-Agent": SYNC_USER_AGENT}

        r_cf = requests.get(OFFICIAL_HYGIENE_FEEDS["cloudflare_v4"], headers=headers, timeout=timeout)
        r_cf.raise_for_status()
        stats["cloudflare_v4"] = self.load_cloudflare_text(r_cf.text)

        r_fa = requests.get(OFFICIAL_HYGIENE_FEEDS["fastly"], headers=headers, timeout=timeout)
        r_fa.raise_for_status()
        stats["fastly"] = self.load_fastly_json(r_fa.json())

        r_drop = requests.get(OFFICIAL_HYGIENE_FEEDS["spamhaus_drop_v4"], headers=headers, timeout=timeout)
        r_drop.raise_for_status()
        stats["spamhaus_drop_v4"] = self.load_spamhaus_drop_jsonl(r_drop.text)

        return stats
