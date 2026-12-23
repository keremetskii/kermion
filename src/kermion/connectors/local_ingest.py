"""Offline local report / stealer config / dark-web dump ingestor with prompt-injection quarantine.

Extracts defanged/fanged observables deterministically (zero LLM hallucination):
- IPv4 addresses, domains, URLs
- SHA-256 file hashes
- CVEs & MITRE ATT&CK technique IDs (e.g., T1059.001)
- Stealer/C2 exfil channels: Telegram Bot Tokens & Discord Webhooks
- BTC & ETH cryptocurrency wallets
"""

from __future__ import annotations

import re

from ..models import ConnectorResult, EntityType, RelationshipType
from ..policy import SecurityPolicyEngine
from .base import BaseConnector


IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,18})\b")
SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
ATTACK_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
TELEGRAM_BOT_RE = re.compile(r"\b\d{8,11}:[A-Za-z0-9_-]{30,45}\b")
DISCORD_WEBHOOK_RE = re.compile(
    r"https?://(?:discord\.com|discordapp\.com)/api/webhooks/\d{15,22}/[A-Za-z0-9_-]{40,90}",
    re.I,
)
BTC_RE = re.compile(r"\b(?:bc1[a-zA-HJ-NP-Z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")

IGNORED_FILE_EXT_DOMAINS = {
    ".exe", ".dll", ".ps1", ".bat", ".vbs", ".lnk", ".zip", ".rar", ".pdf",
    ".docx", ".xlsx", ".txt", ".json", ".yaml", ".yml", ".py", ".js", ".php", ".html",
    ".htm", ".css", ".xml", ".csv", ".log", ".md", ".rst", ".toml", ".ini", ".cfg",
    ".conf", ".env", ".lock", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".tar",
    ".sh", ".bash", ".zsh", ".cmd", ".so", ".elf", ".bin", ".sys", ".msi",
    ".apk", ".dmg", ".iso", ".jar", ".war", ".pcap", ".evtx", ".reg", ".sql",
    ".db", ".sqlite", ".ts", ".tsx", ".jsx", ".go", ".rs", ".rb", ".pl",
    ".cpp", ".hpp", ".java", ".cs", ".svg", ".png", ".jpg", ".jpeg", ".gif",
}

# Tech-stack / framework names that syntactically look like real TLDs (e.g. `.net`, `.js`)
IGNORED_TECH_STACK_DOMAINS = {
    "asp.net", "vb.net", "paint.net", "ado.net", "ml.net", "node.js", "next.js",
    "vue.js", "nuxt.js", "react.js", "three.js", "express.js", "discord.com", "discordapp.com",
}

# Left-context clues indicating a 4-part dotted number is a software version rather than an IPv4 address
VERSION_LEFT_CONTEXT_RE = re.compile(
    r"(?:\b(?:v|ver|version|release|build|patch|openssl|python|chrome|chromium|firefox|edge|"
    r"windows|macos|linux|kernel|android|ios|java|node|dotnet|sdk|nginx|apache|php|ruby|"
    r"postgres|mysql|sqlite|curl|openssh|glibc|systemd|firmware)\s*[:=]?\s*$)",
    re.I,
)


def refang_text(text: str) -> str:
    """Safely normalize defanged CTI indicators (hxxp://, [.], (.), {:}) for deterministic parsing."""
    s = text.replace("hxxps://", "https://").replace("hxxp://", "http://")
    s = s.replace("hXXps://", "https://").replace("hXXp://", "http://")
    s = s.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    s = s.replace("[:]", ":").replace("[://]", "://")
    return s


class LocalTextIngestConnector(BaseConnector):
    """Quarantined local text/report/config parser (always works under TLP:RED / offline)."""

    name = "local_report_ingest"
    supported_entity_types = (EntityType.CAMPAIGN,)
    is_external = False
    is_active = False

    def __init__(self, policy: SecurityPolicyEngine | None = None, context_aware: bool = True) -> None:
        super().__init__()
        self._policy = policy or SecurityPolicyEngine()
        self.context_aware = context_aware

    def parse_text(self, raw_text: str, source_label: str = "inline_report") -> ConnectorResult:
        quarantine = self._policy.quarantine_untrusted_text(raw_text)
        refanged = refang_text(raw_text)

        entities: list[tuple[EntityType, str, dict]] = []
        seen: set[tuple[EntityType, str]] = set()

        def add(etype: EntityType, val: str, attrs: dict | None = None) -> None:
            key = (etype, val.lower())
            if key not in seen:
                seen.add(key)
                entities.append((etype, val, attrs or {"extracted_from": source_label}))

        for match in IPV4_RE.finditer(refanged):
            ip = match.group(0)
            if self.context_aware:
                left_ctx = refanged[max(0, match.start() - 28) : match.start()]
                if VERSION_LEFT_CONTEXT_RE.search(left_ctx) or ip.startswith("0."):
                    continue
            add(EntityType.IP, ip)
        for sha in SHA256_RE.findall(refanged):
            add(EntityType.SHA256, sha.lower())
        for cve in CVE_RE.findall(refanged):
            add(EntityType.CVE, cve.upper())
        for tech in ATTACK_RE.findall(refanged):
            add(EntityType.ATTACK_PATTERN, tech.upper())
        for bot in TELEGRAM_BOT_RE.findall(refanged):
            add(EntityType.TELEGRAM_BOT, bot, {"channel": "telegram_bot_api", "extracted_from": source_label})
        for wh in DISCORD_WEBHOOK_RE.findall(refanged):
            add(EntityType.DISCORD_WEBHOOK, wh, {"channel": "discord_webhook", "extracted_from": source_label})
        for btc in BTC_RE.findall(refanged):
            add(EntityType.CRYPTO_WALLET, btc, {"chain": "BTC", "extracted_from": source_label})
        for eth in ETH_RE.findall(refanged):
            add(EntityType.CRYPTO_WALLET, eth, {"chain": "ETH", "extracted_from": source_label})

        for dom in DOMAIN_RE.findall(refanged):
            low = dom.lower()
            if self.context_aware:
                if any(low.endswith(ext) for ext in IGNORED_FILE_EXT_DOMAINS):
                    continue
                if low in IGNORED_TECH_STACK_DOMAINS:
                    continue
            else:
                legacy_exts = {
                    ".exe", ".dll", ".ps1", ".bat", ".vbs", ".lnk", ".zip", ".rar", ".pdf",
                    ".docx", ".xlsx", ".txt", ".json", ".yaml", ".yml", ".py", ".js", ".php", ".html",
                }
                if any(low.endswith(ext) for ext in legacy_exts) or low in ("discord.com", "discordapp.com"):
                    continue
            if IPV4_RE.fullmatch(low):
                continue
            add(EntityType.DOMAIN, low)

        facts = [
            f"Deterministic local ingestion extracted {len(entities)} observable(s) from '{source_label}'."
        ]
        if quarantine.prompt_injection_detected:
            facts.append(
                "SECURITY ALERT: Indirect prompt-injection pattern(s) detected and quarantined in external text: "
                + ", ".join(quarantine.matched_patterns)
            )

        return ConnectorResult(
            source_name=self.name,
            query_ref=f"local://{source_label}",
            raw_payload={
                "source_label": source_label,
                "char_length": len(raw_text),
                "prompt_injection_detected": quarantine.prompt_injection_detected,
                "matched_injection_patterns": quarantine.matched_patterns,
                "extracted_count": len(entities),
            },
            entities=entities,
            relationships=[],
            facts=facts,
            tainted_untrusted=True,
            prompt_injection_hit=quarantine.prompt_injection_detected,
        )

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        return self.parse_text(value, source_label="campaign_seed")
