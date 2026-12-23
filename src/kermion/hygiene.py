"""Deterministic Pivot Hygiene Engine ("Anti-Explosion Kernel").

Evaluates candidate entities BEFORE autonomous graph expansion to prevent the
5 classic traps that destroy naive AI CTI pivoting:
  1. CDN / Reverse Proxy edge IPs (Cloudflare, Fastly, AWS CloudFront, Google)
  2. Private / Loopback / Cloud Metadata SSRF targets (RFC1918, 169.254.169.254)
  3. Sinkholes (Shadowserver, Spamhaus, CERT, Microsoft sinkhole infrastructure)
  4. Domain Parking (Sedo, Bodis, GoDaddy/Dan parking nameservers & HTML markers)
  5. High-density Shared Hosting & Generic Automated CA certificates (Let's Encrypt)

Also supports ingesting official `MISP/misp-warninglists` JSON files (CC0/BSD-2).
"""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
import re
from typing import Any

from .models import EntityType, HygieneAction, PivotHygieneVerdict, normalize_entity_value
from .policy import (
    BENCHMARK_V4_NET,
    CGNAT_V4_NET,
    TAILSCALE_V6_NET,
    is_plain_rfc1918_ipv4,
    unwrap_embedded_ipv4,
)


# Built-in baseline ranges (production sync updates these from official vendor endpoints & MISP warninglists)
CLOUDFLARE_V4_CIDRS = [
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
]

FASTLY_V4_CIDRS = [
    "23.235.32.0/20",
    "43.249.72.0/22",
    "103.244.50.0/24",
    "103.245.222.0/23",
    "103.245.224.0/24",
    "151.101.0.0/16",
    "199.232.0.0/16",
]

PUBLIC_DNS_AND_INFRA_IPS = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "208.67.222.222",
    "208.67.220.220",
}

KNOWN_SINKHOLE_MARKERS = (
    "sinkhole",
    "shadowserver.org",
    "spamhaus",
    "abuse.ch",
    "blackhole",
    "kaspersky-sinkhole",
    "microsoft-sinkhole",
    "cert.pl",
)

PARKING_NS_SUFFIXES = (
    "sedoparking.com",
    "bodis.com",
    "parkingcrew.net",
    "above.com",
    "domaincontrol.com",
    "dan.com",
    "afternic.com",
    "cashparking.com",
    "parklogic.com",
)

PARKING_HTML_MARKERS = (
    "sedoparking",
    "this domain is for sale",
    "buy this domain",
    "parked free, courtesy of",
    "bodis.com/parking",
    "afternic.com",
)

GENERIC_AUTOMATED_CAS = (
    "let's encrypt",
    "r3",
    "r10",
    "r11",
    "e5",
    "e6",
    "zerossl",
    "google trust services",
    "cloudflare inc ecc ca",
)

CDN_ASNS = {
    "AS13335": "Cloudflare",
    "AS54113": "Fastly",
    "AS20940": "Akamai",
    "AS16625": "Akamai",
}

# Multi-tenant commercial VPS / Cloud hosting ASNs where /24 subnet proximity
# links completely unrelated customers and must NEVER be expanded as ORB clusters!
COMMERCIAL_VPS_SHARED_ASNS: dict[str, str] = {
    "AS24940": "Hetzner Online GmbH",
    "AS14061": "DigitalOcean",
    "AS16276": "OVH SAS",
    "AS16509": "Amazon AWS",
    "AS14618": "Amazon AWS",
    "AS15169": "Google Cloud",
    "AS396982": "Google Cloud",
    "AS8075": "Microsoft Azure",
    "AS20473": "Vultr / Constant",
    "AS63949": "Akamai / Linode",
    "AS51167": "Contabo GmbH",
    "AS31898": "Oracle Cloud",
    "AS12876": "Scaleway / Online S.A.S.",
    "AS45102": "Alibaba Cloud",
    "AS132203": "Tencent Cloud",
    "AS24961": "myLoc managed IT",
    "AS212238": "Datacamp / CDN77",
    "AS9009": "M247 Europe",
}

_COMMERCIAL_VPS_ORG_MARKERS = (
    "hetzner",
    "digitalocean",
    "ovh",
    "amazon",
    "aws",
    "google cloud",
    "google llc",
    "microsoft",
    "azure",
    "vultr",
    "choopa",
    "linode",
    "contabo",
    "oracle",
    "scaleway",
    "alibaba",
    "tencent",
    "m247",
    "datacamp",
)


def is_commercial_vps_asn(asn: str | None = None, org: str | None = None) -> bool:
    """Return True if ASN or org belongs to a multi-tenant commercial VPS/cloud host."""
    if asn:
        norm = asn.strip().upper()
        if not norm.startswith("AS") and norm.isdigit():
            norm = f"AS{norm}"
        if norm in COMMERCIAL_VPS_SHARED_ASNS or norm in CDN_ASNS:
            return True
    if org:
        low_org = org.lower()
        if any(marker in low_org for marker in _COMMERCIAL_VPS_ORG_MARKERS):
            return True
    return False

SHARED_HOSTING_DOMAIN_THRESHOLD = 50

# Auto-generated ISP / VPS reverse-DNS PTR hostnames (never actionable C2/phishing domains!)
ISP_VPS_PTR_PATTERNS = (
    re.compile(r"\.clients\.your-server\.de$", re.I),
    re.compile(r"\.compute(?:-1)?\.amazonaws\.com$", re.I),
    re.compile(r"\.bc\.googleusercontent\.com$", re.I),
    re.compile(r"\.vultrusercontent\.com$", re.I),
    re.compile(r"\.linodeusercontent\.com$", re.I),
    re.compile(r"\.contaboserver\.net$", re.I),
    re.compile(r"^(?:static|dyn|dynamic|host|ip|ec2|node)[.\-]\d+[.\-]\d+", re.I),
    re.compile(r"\.static\.[a-z0-9\-]+\.[a-z]{2,}$", re.I),
)

# Public wildcard IP-reflection DNS services (e.g., `149.248.11.71.sslip.io` -> 149.248.11.71).
# Never attacker-registered C2 domains; keep as passive context and pivot on the underlying IP instead.
WILDCARD_IP_REFLECTION_SUFFIXES = (
    ".sslip.io",
    ".nip.io",
    ".xip.io",
    ".lvh.me",
    ".localtest.me",
    ".traefik.me",
)


class PivotHygieneEngine:
    """Code-enforced pre-pivot hygiene gate with MISP warninglist support."""

    def __init__(self, allow_internal_assets: bool = False) -> None:
        self.allow_internal_assets = allow_internal_assets
        self._cdn_networks: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
        self._sinkhole_networks: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
        self._warninglist_values: dict[str, set[str]] = {}
        self._load_builtin_ranges()

    def _load_builtin_ranges(self) -> None:
        for cidr in CLOUDFLARE_V4_CIDRS:
            self._cdn_networks.append(("cdn_cloudflare", ipaddress.ip_network(cidr)))
        for cidr in FASTLY_V4_CIDRS:
            self._cdn_networks.append(("cdn_fastly", ipaddress.ip_network(cidr)))
        # Well-known public sinkhole demonstration ranges (extendable via MISP warninglists)
        for cidr in ("199.2.137.0/24",):  # Example Shadowserver sinkhole block
            self._sinkhole_networks.append(("sinkhole_shadowserver", ipaddress.ip_network(cidr)))

    def load_misp_warninglist_json(self, path: str | Path) -> int:
        """Load an official MISP warninglist JSON file (CC0-1.0 / BSD-2-Clause)."""
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        list_name = data.get("name", Path(path).stem)
        entries = data.get("list", [])
        loaded = 0
        bucket = self._warninglist_values.setdefault(list_name, set())
        for item in entries:
            if not isinstance(item, str):
                continue
            item = item.strip()
            if "/" in item:
                try:
                    net = ipaddress.ip_network(item, strict=False)
                    if "sinkhole" in list_name.lower():
                        self._sinkhole_networks.append((list_name, net))
                    else:
                        self._cdn_networks.append((list_name, net))
                    loaded += 1
                    continue
                except ValueError:
                    pass
            bucket.add(item.lower())
            loaded += 1
        return loaded

    def evaluate(
        self,
        entity_type: EntityType,
        value: str,
        context: dict[str, Any] | None = None,
    ) -> PivotHygieneVerdict:
        """Return deterministic ALLOW / REROUTE / BLOCK verdict and Pivot Quality Score (0-100)."""
        ctx = context or {}
        norm = normalize_entity_value(entity_type, value)

        # Check loaded MISP warninglists first
        for list_name, values in self._warninglist_values.items():
            if norm.lower() in values:
                return PivotHygieneVerdict(
                    action=HygieneAction.BLOCK,
                    pivot_quality_score=5,
                    category="misp_warninglist",
                    reason=f"Entity '{norm}' matched MISP warninglist '{list_name}'.",
                    matched_rule=list_name,
                )

        if entity_type == EntityType.IP:
            return self._evaluate_ip(norm, ctx)
        if entity_type == EntityType.DOMAIN:
            return self._evaluate_domain(norm, ctx)
        if entity_type == EntityType.ASN:
            return self._evaluate_asn(norm)
        if entity_type == EntityType.CERTIFICATE:
            return self._evaluate_cert(norm, ctx)

        # High-signal artifacts (Telegram bot tokens, Discord webhooks, SHA-256, JA4X, favicon hashes, CVEs)
        if entity_type in (
            EntityType.TELEGRAM_BOT,
            EntityType.DISCORD_WEBHOOK,
            EntityType.JA4_FINGERPRINT,
            EntityType.FAVICON_HASH,
            EntityType.SHA256,
            EntityType.CVE,
        ):
            return PivotHygieneVerdict(
                action=HygieneAction.ALLOW,
                pivot_quality_score=95,
                category="high_signal_artifact",
                reason=f"High-signal {entity_type.value} artifact suitable for low-noise pivoting.",
            )

        return PivotHygieneVerdict(
            action=HygieneAction.ALLOW,
            pivot_quality_score=80,
            category="standard",
            reason="No pivot-explosion traps triggered.",
        )

    def _evaluate_ip(self, ip_str: str, ctx: dict[str, Any]) -> PivotHygieneVerdict:
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category="invalid_ip",
                reason=f"Malformed IP address '{ip_str}'.",
            )

        # 1. Hard SSRF / IPv6 Transition / Private / Loopback / CGNAT / Cloud Metadata guard
        embedded_v4, embed_kind = unwrap_embedded_ipv4(ip_obj)
        if embedded_v4 is not None and embed_kind is not None:
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category=f"ssrf_{embed_kind}",
                reason=(
                    f"IPv6 transition/mapped IP '{ip_str}' embeds IPv4 '{embedded_v4}' ({embed_kind}) "
                    "and is blocked to prevent SSRF bypasses."
                ),
                matched_rule=f"{embed_kind}_ssrf_guard",
            )

        if ip_obj.is_link_local or ip_str == "169.254.169.254":
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category="cloud_metadata_or_link_local",
                reason="Link-local / cloud metadata IP blocked to prevent SSRF & internal leakage.",
                matched_rule="rfc3927_metadata_guard",
            )

        if (isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in CGNAT_V4_NET) or (
            isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj in TAILSCALE_V6_NET
        ):
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category="cgnat_or_overlay_ssrf",
                reason="CGNAT (100.64.0.0/10) or Tailscale overlay IP blocked to prevent internal mesh SSRF.",
                matched_rule="rfc6598_cgnat_tailscale_guard",
            )

        if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in BENCHMARK_V4_NET:
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category="non_routable_ip",
                reason="RFC 2544 benchmarking IP (198.18.0.0/15) has no public CTI pivot value and is blocked.",
                matched_rule="rfc2544_benchmark_guard",
            )

        if is_plain_rfc1918_ipv4(ip_obj):
            if self.allow_internal_assets:
                return PivotHygieneVerdict(
                    action=HygieneAction.ALLOW,
                    pivot_quality_score=70,
                    category="internal_rfc1918_asset",
                    reason=(
                        f"Internal corporate RFC1918 asset '{ip_str}' permitted in local incident graph "
                        "(strictly blocked from all external OSINT connectors; internal MCP/SIEM only)."
                    ),
                    matched_rule="internal_asset_no_external_osint",
                )
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_multicast or ip_obj.is_reserved or ip_obj.is_unspecified:
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category="non_routable_ip",
                reason="Private/loopback/reserved IP has no public CTI pivot value and is blocked.",
                matched_rule="rfc1918_guard",
            )

        # 2. Public recursive resolvers
        if ip_str in PUBLIC_DNS_AND_INFRA_IPS:
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=5,
                category="public_resolver",
                reason=f"Public DNS resolver '{ip_str}' blocked to prevent hairball graph explosion.",
                matched_rule="public_resolver_guard",
            )

        # 3. Known Sinkholes (CIDR or hostname/PTR hint)
        for name, net in self._sinkhole_networks:
            if ip_obj in net:
                return PivotHygieneVerdict(
                    action=HygieneAction.BLOCK,
                    pivot_quality_score=0,
                    category="sinkhole",
                    reason=f"IP '{ip_str}' belongs to known sinkhole range ({name}). Do not correlate victims/families here.",
                    matched_rule=name,
                )
        hostnames = [str(h).lower() for h in ctx.get("hostnames", [])]
        if any(marker in h for h in hostnames for marker in KNOWN_SINKHOLE_MARKERS):
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category="sinkhole_ptr",
                reason=f"IP '{ip_str}' has sinkhole PTR/hostname ({hostnames}); blocking campaign cross-contamination.",
                matched_rule="sinkhole_hostname_marker",
            )

        # 4. CDN / Reverse Proxy Edge IP -> REROUTE to Origin IP Unwrap!
        for name, net in self._cdn_networks:
            if ip_obj in net:
                return PivotHygieneVerdict(
                    action=HygieneAction.REROUTE,
                    pivot_quality_score=15,
                    category=name,
                    reason=(
                        f"IP '{ip_str}' is a shared CDN edge ({name}). "
                        "Raw reverse-IP pivoting would pull millions of unrelated sites."
                    ),
                    reroute_suggestions=[
                        "origin_unwrap_ct_sans",
                        "origin_unwrap_historical_pdns",
                        "origin_unwrap_favicon_mmh3",
                        "origin_unwrap_spf_mx_leak",
                    ],
                    matched_rule=name,
                )

        # 5. Shared Hosting Density Trap
        cohosted_count = int(ctx.get("cohosted_domain_count", 0) or 0)
        if cohosted_count > SHARED_HOSTING_DOMAIN_THRESHOLD:
            return PivotHygieneVerdict(
                action=HygieneAction.REROUTE,
                pivot_quality_score=25,
                category="shared_hosting_high_density",
                reason=(
                    f"IP '{ip_str}' hosts {cohosted_count} domains (>{SHARED_HOSTING_DOMAIN_THRESHOLD} threshold). "
                    "Require secondary artifact (favicon/cert/HTML hash) before linking neighbors."
                ),
                reroute_suggestions=[
                    "pivot_by_favicon_or_dom_hash",
                    "pivot_by_tls_cert_serial",
                ],
                matched_rule="shared_hosting_density_cap",
            )

        # 6. Dedicated / clean IP
        score = 88
        if ctx.get("open_ports"):
            score = min(95, score + 5)
        return PivotHygieneVerdict(
            action=HygieneAction.ALLOW,
            pivot_quality_score=score,
            category="dedicated_or_low_density_ip",
            reason="Public routable IP passed CDN, sinkhole, metadata, and density checks.",
        )

    def _evaluate_domain(self, domain: str, ctx: dict[str, Any]) -> PivotHygieneVerdict:
        if any(marker in domain for marker in KNOWN_SINKHOLE_MARKERS):
            return PivotHygieneVerdict(
                action=HygieneAction.BLOCK,
                pivot_quality_score=0,
                category="sinkhole_domain",
                reason=f"Domain '{domain}' matches known sinkhole pattern.",
                matched_rule="sinkhole_domain_marker",
            )

        # Auto-generated ISP / VPS Reverse-DNS PTR hostname -> REROUTE (never a malicious C2/phishing domain!)
        if any(pat.search(domain) for pat in ISP_VPS_PTR_PATTERNS):
            return PivotHygieneVerdict(
                action=HygieneAction.REROUTE,
                pivot_quality_score=15,
                category="isp_vps_reverse_ptr",
                reason=(
                    f"Hostname '{domain}' is an auto-generated ISP/VPS reverse-DNS PTR record. "
                    "Keep as passive host context; do not pivot as a domain or add to DNS blocklists."
                ),
                reroute_suggestions=["pivot_on_host_ip_ports_and_certs"],
                matched_rule="isp_vps_reverse_ptr_guard",
            )

        # Dynamic wildcard IP-reflection DNS services (sslip.io / nip.io / xip.io) -> REROUTE
        if any(domain.endswith(suf) for suf in WILDCARD_IP_REFLECTION_SUFFIXES):
            return PivotHygieneVerdict(
                action=HygieneAction.REROUTE,
                pivot_quality_score=15,
                category="wildcard_ip_reflection_dns",
                reason=(
                    f"Domain '{domain}' uses a public wildcard IP-reflection DNS service. "
                    "It is not an attacker-registered domain; pivot on the underlying IP instead."
                ),
                reroute_suggestions=["pivot_on_host_ip_ports_and_certs"],
                matched_rule="wildcard_ip_reflection_guard",
            )

        # Parking detection via NS or HTML snippet
        nameservers = [str(ns).lower().rstrip(".") for ns in ctx.get("nameservers", [])]
        for ns in nameservers:
            if any(ns.endswith(suffix) for suffix in PARKING_NS_SUFFIXES):
                return PivotHygieneVerdict(
                    action=HygieneAction.BLOCK,
                    pivot_quality_score=10,
                    category="domain_parking_ns",
                    reason=(
                        f"Domain '{domain}' uses parking nameserver '{ns}'. "
                        "HTML/IP pivots from parked domains create false APT clusters."
                    ),
                    matched_rule=f"parking_ns:{ns}",
                )

        html_snippet = str(ctx.get("html_snippet", "")).lower()
        for marker in PARKING_HTML_MARKERS:
            if marker in html_snippet:
                return PivotHygieneVerdict(
                    action=HygieneAction.BLOCK,
                    pivot_quality_score=10,
                    category="domain_parking_html",
                    reason=f"Domain '{domain}' displays parking boilerplate ('{marker}').",
                    matched_rule=f"parking_html:{marker}",
                )

        return PivotHygieneVerdict(
            action=HygieneAction.ALLOW,
            pivot_quality_score=90,
            category="standard_domain",
            reason="Domain passed sinkhole and parking checks.",
        )

    def _evaluate_asn(self, asn: str) -> PivotHygieneVerdict:
        if asn in CDN_ASNS:
            provider = CDN_ASNS[asn]
            return PivotHygieneVerdict(
                action=HygieneAction.REROUTE,
                pivot_quality_score=15,
                category=f"cdn_asn_{provider.lower()}",
                reason=f"{asn} ({provider}) is a global CDN ASN; do not attribute co-located customers.",
                reroute_suggestions=["origin_unwrap_ct_sans", "origin_unwrap_favicon_mmh3"],
                matched_rule=asn,
            )
        return PivotHygieneVerdict(
            action=HygieneAction.ALLOW,
            pivot_quality_score=75,
            category="standard_asn",
            reason="ASN passed global CDN exclusion list.",
        )

    def _evaluate_cert(self, cert_val: str, ctx: dict[str, Any]) -> PivotHygieneVerdict:
        issuer = str(ctx.get("issuer", "")).lower()
        san_count = int(ctx.get("san_count", 1) or 1)
        if any(ca in issuer for ca in GENERIC_AUTOMATED_CAS) and san_count > 25:
            return PivotHygieneVerdict(
                action=HygieneAction.REROUTE,
                pivot_quality_score=20,
                category="generic_bulk_ca_cert",
                reason=(
                    f"Certificate '{cert_val[:20]}...' is a shared automated CA cert ({issuer}) "
                    f"with {san_count} SANs. Layer with JA4X/HTTP headers before clustering."
                ),
                reroute_suggestions=["layer_with_ja4x_and_http_headers"],
                matched_rule="generic_automated_ca_san_cap",
            )
        return PivotHygieneVerdict(
            action=HygieneAction.ALLOW,
            pivot_quality_score=88,
            category="distinct_certificate",
            reason="Certificate passed generic bulk-CA filter.",
        )
