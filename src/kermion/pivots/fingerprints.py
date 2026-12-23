"""High-Signal Adversary Infrastructure Fingerprinting Engine (CF-014).

Evaluates passive host/web/TLS/SSH observations against declarative profiles for:
  - C2 Frameworks (Cobalt Strike, Sliver, Havoc)
  - Infostealer Panels (LummaC2)
  - AiTM Reverse-Proxy Phishing (Evilginx, Tycoon2FA / Salty2FA)
  - Initial Access Lures (ClickFix fake verification clipboard traps)
  - Operational Relay Boxes (SOHO ORB proxies)
  - Living Off Trusted Sites (LOTS: Telegram Bot, Discord Webhook, Workers/Tunnels)

Zero LLM calls, <1ms, TLP:RED offline-safe.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re
from typing import Any


PROFILES_PATH = Path(__file__).resolve().parent / "data" / "profiles.json"


@dataclass
class InfraObservation:
    target: str
    ports: list[int] = field(default_factory=list)
    jarm: str = ""
    ja4s: str = ""
    favicon_mmh3: str = ""
    http_title: str = ""
    http_headers: str = ""
    html_snippet: str = ""
    tls_subject: str = ""
    tls_issuer: str = ""
    urls: list[str] = field(default_factory=list)
    asn: str = ""
    org: str = ""
    ssh_banner: str = ""


@dataclass
class FingerprintMatch:
    profile_id: str
    family: str
    category: str
    confidence_score: int  # 0..100
    matched_signals: list[str]
    mitre_attack_ids: list[str]
    recommended_pivots: list[str]

    def to_dict(self) -> dict[str, Any]:
        return {
            "profile_id": self.profile_id,
            "family": self.family,
            "category": self.category,
            "confidence_score": self.confidence_score,
            "matched_signals": self.matched_signals,
            "mitre_attack_ids": self.mitre_attack_ids,
            "recommended_pivots": self.recommended_pivots,
        }


class InfraFingerprintEngine:
    """Declarative multi-signal adversary infrastructure fingerprinter."""

    def __init__(self, profiles_path: str | Path | None = None) -> None:
        p = Path(profiles_path) if profiles_path is not None else PROFILES_PATH
        self.profiles: list[dict[str, Any]] = json.loads(p.read_text(encoding="utf-8"))

    def evaluate(self, obs: InfraObservation) -> list[FingerprintMatch]:
        matches: list[FingerprintMatch] = []
        obs_fields: dict[str, Any] = {
            "ports": set(int(x) for x in obs.ports),
            "jarm": (obs.jarm or "").strip().lower(),
            "ja4s": (obs.ja4s or "").strip().lower(),
            "favicon_mmh3": str(obs.favicon_mmh3 or "").strip(),
            "http_title": obs.http_title or "",
            "http_headers": obs.http_headers or "",
            "html_snippet": obs.html_snippet or "",
            "tls_subject": obs.tls_subject or "",
            "tls_issuer": obs.tls_issuer or "",
            "urls": "\n".join(obs.urls or []),
            "asn": (obs.asn or "").strip().upper(),
            "org": obs.org or "",
            "ssh_banner": obs.ssh_banner or "",
        }

        for prof in self.profiles:
            total_score = 0
            hit_labels: list[str] = []
            for sig in prof.get("signals", []):
                fname = str(sig["field"])
                mtype = str(sig["match_type"])
                weight = int(sig.get("weight", 25))
                label = str(sig.get("label", fname))
                val = obs_fields.get(fname)

                hit = False
                if mtype == "exact":
                    candidates = {str(v).lower() for v in sig.get("values", [])}
                    if isinstance(val, str) and val and val.lower() in candidates:
                        hit = True
                elif mtype == "contains_int":
                    wanted = {int(v) for v in sig.get("values", [])}
                    if isinstance(val, set) and (val & wanted):
                        hit = True
                elif mtype == "regex":
                    pat = str(sig.get("pattern", ""))
                    if isinstance(val, str) and val and pat and re.search(pat, val, re.I | re.S):
                        hit = True

                if hit:
                    total_score += weight
                    hit_labels.append(label)

            min_score = int(prof.get("min_score", 45))
            if total_score >= min_score:
                matches.append(
                    FingerprintMatch(
                        profile_id=str(prof["profile_id"]),
                        family=str(prof["family"]),
                        category=str(prof["category"]),
                        confidence_score=min(100, total_score),
                        matched_signals=hit_labels,
                        mitre_attack_ids=list(prof.get("mitre_attack_ids", [])),
                        recommended_pivots=list(prof.get("recommended_pivots", [])),
                    )
                )

        matches.sort(key=lambda m: (-m.confidence_score, m.profile_id))
        return matches
