"""Automated Abuse / Takedown Evidence Dossier Generator (CF-031).

Eliminates registrar/CDN abuse rejections by packaging verifiable forensic evidence:
- Extracts ICANN RDAP abuse@ contacts & registrar metadata from the Dual-Graph
- Automatically separates CDN pass-through mitigation (Cloudflare/Fastly) from Origin VPS host escalation
- Bundles immutable SHA-256 Evidence Receipt manifest & defanged technical proof
- Emits ready-to-send notices for Registrars, CDN Abuse, Hosting Providers, and Telegram Abuse
"""

from __future__ import annotations

from dataclasses import dataclass, field

from ..models import EntityType, HygieneAction, utcnow_iso
from ..reporting.profiles import defang_indicator
from ..storage import DualGraphStore


@dataclass
class TakedownNotice:
    channel: str          # registrar | cdn_provider | origin_host | telegram_abuse
    recipient_hint: str
    subject: str
    body_markdown: str


@dataclass
class TakedownDossier:
    investigation_id: str
    generated_utc: str
    notices: list[TakedownNotice] = field(default_factory=list)
    receipt_manifest_sha256: list[str] = field(default_factory=list)


def build_takedown_dossier(
    store: DualGraphStore,
    investigation_id: str,
    reporter_org: str = "Security Operations / CTI Team",
) -> TakedownDossier:
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = store.get_investigation_entities(inv.id)
    receipts = store.get_investigation_receipts(inv.id)
    now = utcnow_iso()

    clean_domains = [e for e in entities if e.entity_type == EntityType.DOMAIN and e.hygiene_status == HygieneAction.ALLOW]
    cdn_ips = [e for e in entities if e.entity_type == EntityType.IP and e.hygiene_status == HygieneAction.REROUTE]
    origin_ips = [e for e in entities if e.entity_type == EntityType.IP and e.hygiene_status == HygieneAction.ALLOW]
    tg_bots = [e for e in entities if e.entity_type == EntityType.TELEGRAM_BOT]
    rdap_emails = [e.canonical_value for e in entities if e.entity_type == EntityType.EMAIL]
    manifest = [f"{r.source_name}:{r.content_sha256}" for r in receipts]

    notices: list[TakedownNotice] = []

    if clean_domains:
        dom_list = "\n".join(f"- `{defang_indicator('domain', d.canonical_value)}`" for d in clean_domains[:15])
        recipient = ", ".join(rdap_emails[:3]) if rdap_emails else "ICANN RDAP Registrar abuse@ contact"
        notices.append(
            TakedownNotice(
                channel="registrar",
                recipient_hint=recipient,
                subject=f"[DNS Abuse / Phishing Takedown Request] {defang_indicator('domain', clean_domains[0].canonical_value)}",
                body_markdown=(
                    f"To: {recipient}\n"
                    f"From: {reporter_org}\nDate (UTC): {now}\n\n"
                    f"We request suspension under ICANN DNS Abuse obligations for the following malicious domain(s) "
                    f"observed in active credential phishing / malware distribution ({inv.title}):\n\n"
                    f"{dom_list}\n\n"
                    f"**Forensic Evidence Receipts (SHA-256):** `{len(manifest)}` verified passive collection record(s) attached.\n"
                    + "\n".join(f"- `{m[:48]}`" for m in manifest[:6])
                ),
            )
        )

    if cdn_ips and clean_domains:
        notices.append(
            TakedownNotice(
                channel="cdn_provider",
                recipient_hint="CDN Trust & Safety / Cloudflare Abuse Portal",
                subject=f"[CDN Pass-Through Phishing Mitigation] {defang_indicator('domain', clean_domains[0].canonical_value)}",
                body_markdown=(
                    f"Domain `{defang_indicator('domain', clean_domains[0].canonical_value)}` is actively proxied through "
                    f"CDN edge IP(s): {', '.join(defang_indicator('ip', i.canonical_value) for i in cdn_ips[:5])}.\n"
                    "Requesting interstitial phishing warning placement and forwarding of abuse report to upstream origin host."
                ),
            )
        )

    if origin_ips:
        notices.append(
            TakedownNotice(
                channel="origin_host",
                recipient_hint="Upstream ASN / Hosting Provider abuse@ (per RDAP/RIPEstat)",
                subject=f"[Malicious C2 / Phishing Origin Server Report] {defang_indicator('ip', origin_ips[0].canonical_value)}",
                body_markdown=(
                    f"Verified passive infrastructure correlation identified dedicated origin C2 / phishing server(s):\n"
                    + "\n".join(f"- `{defang_indicator('ip', i.canonical_value)}`" for i in origin_ips[:10])
                    + f"\n\nBacked by {len(manifest)} timestamped SHA-256 collection receipt(s)."
                ),
            )
        )

    if tg_bots:
        notices.append(
            TakedownNotice(
                channel="telegram_abuse",
                recipient_hint="abuse@telegram.org",
                subject="[Infostealer Exfiltration Bot Abuse Report]",
                body_markdown=(
                    "The following Telegram Bot ID(s) were extracted from active infostealer telemetry and are being "
                    "abused to exfiltrate stolen user credentials:\n"
                    + "\n".join(f"- Bot ID prefix `{b.canonical_value.split(':')[0]}` (full token preserved in evidence store)" for b in tg_bots[:10])
                ),
            )
        )

    return TakedownDossier(
        investigation_id=inv.id,
        generated_utc=now,
        notices=notices,
        receipt_manifest_sha256=manifest,
    )
