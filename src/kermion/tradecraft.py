"""Class-Level CTI Investigation Playbooks & Living MACO Malware Family Registry (CF-098, CF-099).

Architecture rationale (avoiding stale 80-file static malware encyclopedias):
  1. **Evergreen Class-Level Investigation Playbooks (`CLASS_PLAYBOOKS`):**
     Deep, structured tradecraft decision trees (expected telemetry adapters, ordered steps,
     high-signal pivots, pivot traps, falsification checklists, starter MECE ACH hypotheses,
     and concrete detections) across the 4 highest-demand threat classes:
       - `infostealer_ecosystem`
       - `rat_and_c2_frameworks`
       - `aitm_identity_phishing`
       - `edge_appliance_nday_apt`
  2. **Living Malware Family & MACO Config Registry (`malware_registry.json`):**
     Compact, data-driven 2024-2026 family profiles mapped to CCCS MACO config fields with an
     explicit 180-day freshness check (`stale_intel_warning=True` whenever a profile ages out).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


_REGISTRY_PATH = Path(__file__).resolve().parent / "tradecraft_data" / "malware_registry.json"


@dataclass(frozen=True)
class ClassTradecraftPlaybook:
    class_id: str
    name: str
    summary: str
    primary_pirs: tuple[str, ...]
    expected_telemetry_adapters: tuple[str, ...]
    ordered_steps: tuple[dict[str, str], ...]
    high_signal_pivots: tuple[str, ...]
    pivot_traps_to_avoid: tuple[str, ...]
    falsification_checklist: tuple[str, ...]
    starter_ach_hypotheses: tuple[dict[str, Any], ...]
    recommended_detections: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "class_id": self.class_id,
            "name": self.name,
            "summary": self.summary,
            "primary_pirs": list(self.primary_pirs),
            "expected_telemetry_adapters": list(self.expected_telemetry_adapters),
            "ordered_steps": [dict(s) for s in self.ordered_steps],
            "high_signal_pivots": list(self.high_signal_pivots),
            "pivot_traps_to_avoid": list(self.pivot_traps_to_avoid),
            "falsification_checklist": list(self.falsification_checklist),
            "starter_ach_hypotheses": [dict(h) for h in self.starter_ach_hypotheses],
            "recommended_detections": list(self.recommended_detections),
        }


CLASS_PLAYBOOKS: dict[str, ClassTradecraftPlaybook] = {
    "infostealer_ecosystem": ClassTradecraftPlaybook(
        class_id="infostealer_ecosystem",
        name="Infostealer Ecosystem & Session-Cookie Hijack Investigation Playbook",
        summary=(
            "End-to-end investigation workflow for MaaS infostealers (LummaC2, Vidar 2.0, Stealc, Rhadamanthys, "
            "ACR/Amatera, RedLine), ClickFix/FakeCAPTCHA delivery, Dead-Drop/On-Chain C2 resolution, and ITDR session triage."
        ),
        primary_pirs=(
            "Identify the initial delivery vector (ClickFix, malvertising, trojanized repo, phishing) and affected OSes (Windows/macOS).",
            "Extract true C2 endpoints (unwrapping Dead-Drop Resolvers, Cloudflare proxies, or EtherHiding smart contracts) and affiliate build_id.",
            "Determine which corporate SSO cookies, API tokens, or browser credentials were exposed for immediate session revocation.",
            "Assess whether the infection is commodity eCrime MaaS or a precursor to an Initial Access Broker (IAB) / targeted intrusion.",
        ),
        expected_telemetry_adapters=("maco_sandbox_config", "sysmon_evtx_ocsf", "zeek_suricata_eve", "email_phishing_eml"),
        ordered_steps=(
            {"step": "1. Triage Delivery & Execution", "action": "Ingest Sysmon/EVTX/OCSF or .eml telemetry; check Win+R/mshta/PowerShell/osascript ClickFix chains and browser child processes."},
            {"step": "2. Extract MACO Config & Dead-Drops", "action": "Ingest MACO/CAPE/Triage JSON; extract family, build/campaign_id, http/tcp C2s, Telegram/Discord handles, and 0x... EtherHiding smart contracts."},
            {"step": "3. Unwrap Infrastructure Safely", "action": "Run check_pivot_hygiene on all C2 domains/IPs; reroute Cloudflare/CDN edges and blockchain RPCs to origin/account pivots."},
            {"step": "4. ITDR Blast-Radius & Cookie Revocation", "action": "Check Cloud/Entra ID audit logs for post-infection session-cookie replay from anomalous residential/VPS ASNs; revoke refresh tokens immediately."},
            {"step": "5. Falsify Attribution & Emit Detections", "action": "Run ACH separating commodity MaaS affiliate from targeted actor; export Sigma/YARA/KQL rules for ClickFix, AppBound memory injection, and C2 URIs."},
        ),
        high_signal_pivots=(
            "Affiliate build_id / campaign_id inside MACO config or exfil log header",
            "Dead-Drop Resolver profile handles (Steam/Telegram/GitHub accounts)",
            "EtherHiding smart-contract address (0x...) on BSC/ETH",
            "Secondary payload overlap (e.g., NetSupport RAT / clipper dropped by ACR/Amatera)",
        ),
        pivot_traps_to_avoid=(
            "NEVER blocklist Cloudflare edge IPs, public blockchain RPC domains (ankr/bsc-testnet), or legitimate DLLs (sqlite3.dll).",
            "NEVER attribute two MaaS infections to the same operator solely because both ran LummaC2 or Vidar 2.0.",
            "NEVER pivot on /24 subnets of commercial VPS providers hosting stealer panels.",
        ),
        falsification_checklist=(
            "Does an independent second source corroborate the affiliate build_id or delivery lure domain beyond family name?",
            "Could the suspicious PowerShell/osascript execution be an authorized IT script or developer tool?",
            "Were corporate session cookies actually replayed in Cloud/Entra ID logs, or was only personal browser data exposed?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "Opportunistic commodity MaaS infostealer affiliate (ClickFix/malvertising) with subsequent credential marketplace resale risk.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Targeted intrusion / IAB operator deploying custom-configured infostealer specifically to harvest corporate SSO/VPN access.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Benign developer/admin activity, false-positive heuristic, or isolated personal-device infection with zero corporate token exposure.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "Sysmon Event ID 1: explorer.exe -> mshta/powershell/cmd/osascript clipboard-paste ClickFix execution",
            "Sysmon Event ID 8/10: unsigned process injecting into chrome.exe/msedge.exe (Vidar 2.0 AppBound bypass)",
            "Entra ID / Okta: session-cookie replay from new ASN/JA4 without interactive MFA challenge",
            "Zeek/Suricata: HTTP POST archive uploads to freshly registered .shop/.top/.sbs domains or suspicious Telegram Bot API calls",
        ),
    ),
    "rat_and_c2_frameworks": ClassTradecraftPlaybook(
        class_id="rat_and_c2_frameworks",
        name="RAT & C2 Framework (AsyncRAT, Remcos, Cobalt Strike, Sliver, Havoc) Investigation Playbook",
        summary=(
            "Structured investigation workflow to extract beacon/RAT configs, pivot on high-signal certificates/watermarks/JARM, "
            "map lateral pivoting (SMB pipes/SOCKS5), and prevent false APT attribution on commodity/cracked tooling."
        ),
        primary_pirs=(
            "Extract the authoritative C2 config (hosts, URIs, ports, mutex, encryption key, watermark/CA cert) via MACO/memory dump.",
            "Determine whether the C2 operator is an authorized internal red team, commodity crimeware/IAB, or tracked APT intrusion set.",
            "Identify internal lateral movement pivots (SMB named pipes, SOCKS5 tunnels, CrossC2 Linux/macOS hosts).",
        ),
        expected_telemetry_adapters=("maco_sandbox_config", "sysmon_evtx_ocsf", "zeek_suricata_eve", "email_phishing_eml"),
        ordered_steps=(
            {"step": "1. Extract Beacon / RAT Config", "action": "Ingest MACO/CAPE/memory config JSON; capture C2 host:port, URIs, mutex, Assigned Name, encryption key, and Cobalt Strike 4-byte watermark."},
            {"step": "2. Fingerprint Passive Infrastructure", "action": "Run fingerprint_infrastructure on C2 IPs/ports/JARM/TLS certs/favicons; check check_pivot_hygiene to skip CDN redirectors and VPS /24 traps."},
            {"step": "3. Rule Out Authorized Red Team First", "action": "Cross-check C2 IPs, Sliver/Havoc/CS watermarks, and timestamps against internal red-team engagement windows before escalating as APT."},
            {"step": "4. Map Internal Pivoting & Scope", "action": "Query Sysmon/Zeek telemetry via DuckDB SQL for SMB named-pipe anomalies (Event ID 17/18), long-lived HTTPS jitter beacons, and SOCKS5 egress."},
            {"step": "5. Cluster Conservatively & Export", "action": "Require unique cert/key/watermark + infra overlap before clustering; reject leaked CS watermarks (0, 305419896, 1359593325) as attribution proof."},
        ),
        high_signal_pivots=(
            "Non-leaked Cobalt Strike Watermark + RSA PublicKey hash",
            "Custom Sliver operator CA certificate serial / mTLS fingerprint",
            "Unique Remcos SETTINGS Assigned Name + Mutex + RC4 key tuple",
            "Custom Malleable C2 URI/header profile + favicon mmh3 on direct TeamServer",
        ),
        pivot_traps_to_avoid=(
            "NEVER attribute based on cracked Cobalt Strike watermarks (0x00000000, 305419896, 1359593325, 987654321) or default CN=AsyncRAT Server.",
            "NEVER blocklist dynamic DNS apex domains (.duckdns.org, .ddns.net) or commercial VPS /24 subnets.",
            "Do NOT conflate commodity AsyncRAT/Remcos loaders with nation-state APTs without corroborated TTP + infrastructure overlap.",
        ),
        falsification_checklist=(
            "Is the watermark/certificate actually unique to this operator or present in public leaked builder corpuses?",
            "Was an authorized red-team or purple-team exercise active during the observed beacon window?",
            "Are the observed external IPs true TeamServers or ephemeral CDN/cloud redirectors?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "Financially motivated crimeware / IAB deploying commodity or cracked C2/RAT tooling prior to ransomware handoff.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Targeted espionage / tracked intrusion set reusing custom C2 infrastructure, certificates, or Malleable profiles.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Authorized internal red-team / purple-team emulation or misclassified security testing infrastructure.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "Sysmon Event ID 17/18: anomalous SMB Named Pipes (msagent_*, postex_*, custom pivot pipes)",
            "Zeek ssl.log / Suricata TLS: self-signed C2 certificates, anomalous JA3/JA4S pairs, periodic beacon jitter intervals",
            "EDR memory scanning: unbacked RX memory regions matching Sliver/Havoc/Cobalt Strike sleep obfuscation",
        ),
    ),
    "aitm_identity_phishing": ClassTradecraftPlaybook(
        class_id="aitm_identity_phishing",
        name="Adversary-in-the-Middle (Evilginx3 / Tycoon2FA) Identity Phishing Playbook",
        summary=(
            "Investigation tradecraft for reverse-proxy MFA-bypass phishing kits targeting Entra ID, Okta, and Google Workspace: "
            ".eml forensics, Cloudflare/Turnstile Origin Unwrap, and cloud identity token-replay containment."
        ),
        primary_pirs=(
            "Trace the phishing lure from .eml headers and redirect chains to the true AiTM reverse-proxy origin server.",
            "Identify every victim account whose session cookie or MFA token was captured and replayed in cloud audit logs.",
            "Detect post-compromise persistence (rogue MFA device registration, OAuth app consent, hidden inbox forwarding rules).",
        ),
        expected_telemetry_adapters=("email_phishing_eml", "cloud_identity_audit", "zeek_suricata_eve"),
        ordered_steps=(
            {"step": "1. Parse .eml & Lure Redirect Chain", "action": "Ingest phishing .eml; verify SPF/DKIM/DMARC failures, Reply-To spoofing, Received hop IPs, and embedded redirector URLs."},
            {"step": "2. Unwrap CDN/Turnstile Front-Ends", "action": "Run Pivot Hygiene on lure domains; do NOT block Cloudflare edge IPs—pivot via CT SAN bursts, SPF/MX, historical pDNS, and favicon hashes."},
            {"step": "3. Hunt Token Replay in Cloud Logs", "action": "Ingest Entra ID / CloudTrail / M365 logs; correlate victim login session IDs across sudden ASN/IP/User-Agent shifts within minutes of click."},
            {"step": "4. Audit Identity Persistence", "action": "Check cloud logs for AddApplicationPassword, ConsentToApplication, rogue authenticator registration, and MailItemsAccessed / inbox rules."},
            {"step": "5. Contain & Calibrate Attribution", "action": "Revoke all refresh tokens for exposed users; cluster PhaaS campaigns via backend origin/registrar patterns rather than generic Tycoon2FA HTML."},
        ),
        high_signal_pivots=(
            "Wildcard Let's Encrypt CT SAN lookalike clusters targeting corporate SSO",
            "Backend reverse-proxy origin IP leaked via historical pDNS or direct-IP TLS cert",
            "Shared residential-proxy egress ASN / JA4 during Entra ID token replay",
        ),
        pivot_traps_to_avoid=(
            "NEVER blocklist Cloudflare CDN IPs, Cloudflare Turnstile domains, or proxied legitimate Microsoft/Okta/Google login URLs.",
            "NEVER attribute two Tycoon2FA incidents to one actor solely from shared PhaaS kit JavaScript.",
        ),
        falsification_checklist=(
            "Did the user actually complete authentication on the AiTM proxy, or only click the initial redirect link?",
            "Could the anomalous sign-in ASN be a legitimate corporate VPN, Zscaler/Netskope egress, or mobile carrier roaming?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "Targeted BEC / PhaaS AiTM intrusion compromising corporate cloud sessions for inbox/OAuth persistence.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Broad opportunistic credential-harvesting sweep with click exposure only and no confirmed session replay.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Authorized phishing simulation or benign travel/corporate-proxy sign-in anomaly.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "Cloud Identity: session token used from two distinct ASNs/devices within <30 minutes without new interactive MFA",
            "Cloud Identity: inbox rule creation + OAuth app consent / MFA factor addition immediately following anomalous login",
            "DNS / CT Monitoring: lookalike SSO domain certificates issued for corporate brand + login/sso/auth keywords",
        ),
    ),
    "edge_appliance_nday_apt": ClassTradecraftPlaybook(
        class_id="edge_appliance_nday_apt",
        name="Edge Appliance Zero-Day / N-Day & SOHO ORB Relay Intrusion Playbook",
        summary=(
            "Investigation workflow for internet-facing VPN/firewall/gateway exploitation (Ivanti, Fortinet, Palo Alto, Cisco, VMware) "
            "characterized by compromised SOHO ORB relay networks, commercial VPS /24 traps, and webshell/rootkit persistence."
        ),
        primary_pirs=(
            "Confirm whether observed edge-appliance anomalies represent active exploitation (CISA KEV / N-day) vs. internet-wide mass scanning.",
            "Distinguish true adversary-controlled C2 nodes from compromised third-party SOHO ORB relays and multi-tenant VPS neighbors.",
            "Verify whether post-exploitation credential dumping, webshells, or lateral pivots into internal AD/cloud occurred.",
        ),
        expected_telemetry_adapters=("zeek_suricata_eve", "sysmon_evtx_ocsf", "cloud_identity_audit", "tip_stix_misp"),
        ordered_steps=(
            {"step": "1. Triage Vulnerability & KEV Priority", "action": "Correlate target appliance CPE/CVE against CISA KEV + EPSS/SSVC; confirm exposed patch level before attributing exploitation."},
            {"step": "2. Separate Scanner Noise vs. Post-Exploit", "action": "Query Zeek/Suricata & appliance logs via DuckDB SQL for follow-on outbound connections, config exports, or unauthenticated CGI/API writes."},
            {"step": "3. Apply ORB & Commercial VPS Hygiene", "action": "Evaluate attacker IPs with check_pivot_hygiene & fingerprint_infrastructure; segregate residential/SOHO ORBs and skip VPS /24 subnet pivots."},
            {"step": "4. Check Internal Lateral Blast Radius", "action": "Ingest internal Sysmon/AD/CloudTrail logs to check whether stolen VPN/LDAP service accounts authenticated internally."},
            {"step": "5. Calibrate Attribution Honesty (ACH)", "action": "Because SOHO ORB networks are shared across multiple espionage clusters, enforce ICD 203 Low Confidence cap on unresolved ACH ties."},
        ),
        high_signal_pivots=(
            "SNI-gated TLS brand impersonation certificates on commercial VPS (e.g., CN=www.microsoft.com on Vultr/Hetzner)",
            "Custom webshell/backdoor SHA-256 hashes & unique URI paths",
            "Post-exploitation staging server JARM + SSH host key reuse",
        ),
        pivot_traps_to_avoid=(
            "NEVER treat a compromised SOHO router / residential IP (ORB relay) as exclusive proof of one APT without malware/TTP corroboration.",
            "NEVER run /24 reverse-IP expansion on Hetzner, Vultr, DigitalOcean, OVH, or AWS subnets.",
            "NEVER classify opportunistic CVE scanners (Shodan/Censys/GreyNoise/masscan) as confirmed intrusion C2.",
        ),
        falsification_checklist=(
            "Is the source IP an ephemeral SOHO ORB proxy or mass internet vulnerability scanner?",
            "Is there corroborated evidence of post-exploitation execution beyond an HTTP 200/404 probe?",
            "Does ACH show a tie between espionage attribution (H1) and opportunistic N-day exploitation (H2)?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "Targeted espionage intrusion exploiting edge appliance vulnerability via ORB relay infrastructure for persistent internal access.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Opportunistic mass N-day exploitation / ransomware IAB scanning exposed appliances without bespoke post-exploitation.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Unauthenticated internet vulnerability scanning or failed probe with zero confirmed compromise.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "Zeek/Suricata: outbound connections initiated directly from edge VPN/firewall management interface to unknown VPS/ORB IPs",
            "Appliance Integrity: unexpected file modifications, webshell paths, or local admin account creation outside maintenance windows",
            "AD / Identity: LDAP bind or Kerberos TGT anomalies originating from edge-appliance service accounts",
        ),
    ),
}


class TradecraftPlaybookLibrary:
    """Lookup engine for evergreen Class-Level Playbooks and freshness-tracked MACO Malware Registry."""

    def __init__(self, registry_path: Path | None = None) -> None:
        self._registry_path = registry_path or _REGISTRY_PATH
        raw = json.loads(self._registry_path.read_text(encoding="utf-8"))
        self.schema_version = str(raw.get("schema_version", "kermion.malware_registry.v1"))
        self.freshness_window_days = int(raw.get("freshness_window_days", 180))
        self.families: list[dict[str, Any]] = list(raw.get("families") or [])

    def list_playbooks(self) -> list[dict[str, Any]]:
        return [
            {
                "class_id": pb.class_id,
                "name": pb.name,
                "summary": pb.summary,
                "expected_telemetry_adapters": list(pb.expected_telemetry_adapters),
                "family_count": sum(1 for f in self.families if f.get("threat_class") == pb.class_id),
            }
            for pb in CLASS_PLAYBOOKS.values()
        ]

    def get_playbook(self, class_id: str, *, include_families: bool = True, as_of_utc: datetime | None = None) -> dict[str, Any]:
        key = (class_id or "").strip().lower()
        pb = CLASS_PLAYBOOKS.get(key)
        if pb is None:
            # Fuzzy fallback on partial match
            for cid, cand in CLASS_PLAYBOOKS.items():
                if key in cid or key in cand.name.lower():
                    pb = cand
                    break
        if pb is None:
            raise KeyError(f"Unknown threat-class playbook '{class_id}'. Available: {', '.join(sorted(CLASS_PLAYBOOKS))}")

        out = pb.to_dict()
        if include_families:
            out["linked_malware_families"] = [
                self._annotate_freshness(f, as_of_utc=as_of_utc)
                for f in self.families
                if f.get("threat_class") == pb.class_id
            ]
        return out

    def _annotate_freshness(self, family: dict[str, Any], *, as_of_utc: datetime | None = None) -> dict[str, Any]:
        now = as_of_utc or datetime.now(timezone.utc)
        verified_raw = str(family.get("last_verified_utc") or "")
        age_days = 9999
        try:
            dt = datetime.fromisoformat(verified_raw.replace("Z", "+00:00"))
            age_days = max(0, int((now - dt).total_seconds() // 86400))
        except ValueError:
            pass
        stale = age_days > self.freshness_window_days
        enriched = dict(family)
        enriched["age_days"] = age_days
        enriched["stale_intel_warning"] = stale
        if stale:
            enriched["freshness_note"] = (
                f"STALE_INTEL_WARNING: Profile last verified {age_days} days ago (>{self.freshness_window_days}d). "
                "Validate current C2/config behavior against live telemetry before relying on static indicators."
            )
        return enriched

    def lookup_malware_family(
        self,
        query: str,
        *,
        threat_class: str | None = None,
        as_of_utc: datetime | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        q = (query or "").strip().lower()
        cls_filter = (threat_class or "").strip().lower()
        matches: list[tuple[int, dict[str, Any]]] = []

        for fam in self.families:
            if cls_filter and str(fam.get("threat_class", "")).lower() != cls_filter:
                continue
            fid = str(fam.get("family_id", "")).lower()
            cname = str(fam.get("canonical_name", "")).lower()
            aliases = [str(a).lower() for a in (fam.get("aliases") or [])]
            blob = json.dumps(fam, ensure_ascii=False).lower()

            score = 0
            if not q:
                score = 1
            elif q == fid or q == cname or q in aliases:
                score = 100
            elif q in fid or q in cname or any(q in a for a in aliases):
                score = 60
            elif q in blob:
                score = 20

            if score > 0:
                matches.append((score, self._annotate_freshness(fam, as_of_utc=as_of_utc)))

        matches.sort(key=lambda x: (-x[0], str(x[1].get("family_id", ""))))
        return [m[1] for m in matches[: max(1, min(20, int(limit)))]]
