"""Continuous Watchtower Mode — Open-Source Pre-Attack / IOFA Staging Monitor ("Left of Boom").

Distills a completed investigation's unique **Infrastructure DNA** (non-CDN ASNs, favicon mmh3,
JA4/JARM hashes, certificate issuer patterns, domain naming regexes, origin /24 subnets) into
persistent passive WatchRules that continuously flag newly staged adversary infrastructure days
or weeks before weaponization (inspired by Silent Push IOFA).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import ipaddress
import json
from pathlib import Path
import re
from typing import Any

from .models import EntityType, HygieneAction, new_id, utcnow_iso
from .storage import DualGraphStore


@dataclass
class WatchRule:
    rule_id: str
    name: str
    source_investigation_id: str
    domain_regexes: list[str] = field(default_factory=list)
    watched_asns: list[str] = field(default_factory=list)
    watched_prefixes: list[str] = field(default_factory=list)
    watched_favicons: list[str] = field(default_factory=list)
    watched_ja4: list[str] = field(default_factory=list)
    watched_exfil_tokens: list[str] = field(default_factory=list)
    created_at: str = field(default_factory=utcnow_iso)


@dataclass
class WatchtowerAlert:
    alert_id: str
    rule_id: str
    rule_name: str
    matched_signals: list[str]
    confidence_score: int
    candidate_event: dict[str, Any]
    detected_at: str = field(default_factory=utcnow_iso)


class WatchtowerEngine:
    """Distills Infrastructure DNA from Dual-Graph cases and evaluates passive incoming telemetry."""

    def __init__(self, rules_path: str | Path | None = None) -> None:
        self.rules_path = Path(rules_path) if rules_path else None
        self.rules: dict[str, WatchRule] = {}
        if self.rules_path and self.rules_path.exists():
            data = json.loads(self.rules_path.read_text(encoding="utf-8"))
            for r in data.get("rules", []):
                rule = WatchRule(**r)
                self.rules[rule.rule_id] = rule

    def distill_from_investigation(
        self,
        store: DualGraphStore,
        investigation_id: str,
        rule_name: str | None = None,
    ) -> WatchRule:
        """One-click conversion of a verified investigation into a standing IOFA WatchRule."""
        inv = store.get_investigation(investigation_id)
        if not inv:
            raise ValueError(f"Investigation {investigation_id} not found.")

        entities = [e for e in store.get_investigation_entities(inv.id) if e.hygiene_status == HygieneAction.ALLOW]
        dom_regexes: list[str] = []
        asns: list[str] = []
        prefixes: list[str] = []
        favicons: list[str] = []
        ja4s: list[str] = []
        exfils: list[str] = []

        for e in entities:
            if e.entity_type == EntityType.DOMAIN:
                # Extract distinctive root label stem (ignoring generic short tokens)
                labels = [p for p in e.canonical_value.split(".") if len(p) >= 6]
                if labels:
                    stem = re.escape(labels[0].split("-")[0] if "-" in labels[0] and len(labels[0].split("-")[0]) >= 5 else labels[0])
                    pat = rf".*{stem}.*"
                    if pat not in dom_regexes:
                        dom_regexes.append(pat)
            elif e.entity_type == EntityType.ASN:
                asns.append(e.canonical_value.upper())
            elif e.entity_type == EntityType.IP:
                try:
                    net = ipaddress.ip_network(f"{e.canonical_value}/24", strict=False)
                    pref = str(net)
                    if pref not in prefixes:
                        prefixes.append(pref)
                except ValueError:
                    pass
            elif e.entity_type == EntityType.FAVICON_HASH:
                favicons.append(e.canonical_value)
            elif e.entity_type == EntityType.JA4_FINGERPRINT:
                ja4s.append(e.canonical_value)
            elif e.entity_type in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK):
                exfils.append(e.canonical_value)

        rule = WatchRule(
            rule_id=f"WT-{new_id()[:8]}",
            name=rule_name or f"Watchtower IOFA: {inv.title}",
            source_investigation_id=inv.id,
            domain_regexes=dom_regexes[:10],
            watched_asns=sorted(set(asns)),
            watched_prefixes=sorted(set(prefixes)),
            watched_favicons=sorted(set(favicons)),
            watched_ja4=sorted(set(ja4s)),
            watched_exfil_tokens=sorted(set(exfils)),
        )
        self.rules[rule.rule_id] = rule
        self._save()
        return rule

    def sweep_events(self, passive_events: list[dict[str, Any]]) -> list[WatchtowerAlert]:
        """Evaluate passive CT-log / NRD / urlscan / scan events against all standing WatchRules."""
        alerts: list[WatchtowerAlert] = []
        for ev in passive_events:
            ev_dom = str(ev.get("domain", "")).lower()
            ev_ip = str(ev.get("ip", "")).strip()
            ev_asn = str(ev.get("asn", "")).upper()
            ev_fav = str(ev.get("favicon_hash", "")).strip()
            ev_ja4 = str(ev.get("ja4", "")).strip()
            ev_exfil = str(ev.get("exfil_token", "")).strip()

            for rule in self.rules.values():
                signals: list[str] = []
                score = 0

                if ev_dom:
                    for pat in rule.domain_regexes:
                        if re.search(pat, ev_dom, re.I):
                            signals.append(f"domain_pattern:{pat}")
                            score += 35
                            break

                if ev_asn and ev_asn in rule.watched_asns:
                    signals.append(f"asn_match:{ev_asn}")
                    score += 25

                if ev_ip:
                    try:
                        ip_obj = ipaddress.ip_address(ev_ip)
                        for pref in rule.watched_prefixes:
                            if ip_obj in ipaddress.ip_network(pref, strict=False):
                                signals.append(f"origin_subnet_match:{pref}")
                                score += 45
                                break
                    except ValueError:
                        pass

                if ev_fav and ev_fav in rule.watched_favicons:
                    signals.append(f"favicon_mmh3:{ev_fav}")
                    score += 50

                if ev_ja4 and ev_ja4 in rule.watched_ja4:
                    signals.append(f"ja4_match:{ev_ja4}")
                    score += 45

                if ev_exfil and ev_exfil in rule.watched_exfil_tokens:
                    signals.append("exfil_token_reuse")
                    score += 75

                if signals:
                    alerts.append(
                        WatchtowerAlert(
                            alert_id=f"WTA-{new_id()[:8]}",
                            rule_id=rule.rule_id,
                            rule_name=rule.name,
                            matched_signals=signals,
                            confidence_score=min(100, score),
                            candidate_event=ev,
                        )
                    )
        alerts.sort(key=lambda a: -a.confidence_score)
        return alerts

    def _save(self) -> None:
        if not self.rules_path:
            return
        self.rules_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"rules": [asdict(r) for r in self.rules.values()]}
        self.rules_path.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
