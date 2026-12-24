"""Class-Level CTI Investigation Playbooks & Living MACO Malware Family Registry (CF-098, CF-099).

Architecture rationale (avoiding stale 80-file static malware encyclopedias):
  1. **Evergreen Class-Level Investigation Playbooks (`CLASS_PLAYBOOKS`):**
     Deep, structured tradecraft decision trees (expected telemetry adapters, ordered steps,
     high-signal pivots, pivot traps, falsification checklists, starter MECE ACH hypotheses,
     and concrete detections) across all 8 high-demand threat classes:
       - `infostealer_ecosystem`
       - `rat_and_c2_frameworks`
       - `aitm_identity_phishing`
       - `edge_appliance_nday_apt`
       - `ransomware_and_iab_extortion`
       - `software_supply_chain_and_cicd`
       - `cloud_saas_identity_intrusion`
       - `frontier_ai_and_agent_misuse`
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
    "ransomware_and_iab_extortion": ClassTradecraftPlaybook(
        class_id="ransomware_and_iab_extortion",
        name="Ransomware, Double-Extortion & Initial Access Broker (IAB) Playbook",
        summary=(
            "End-to-end investigation workflow for pre-ransomware hands-on-keyboard intrusions and RaaS affiliates "
            "(Akira, RansomHub, Qilin, LockBit clones): RMM abuse, AD/ESXi lateral movement, Rclone bulk exfil, "
            "and anti-conflation attribution across multi-affiliate RaaS ecosystems."
        ),
        primary_pirs=(
            "Identify the initial access vector (compromised VPN without MFA, IAB handoff, edge N-day, or infostealer cookie) and exact dwell-time window.",
            "Confirm whether data exfiltration occurred (Rclone/MegaSync/WinSCP/SFTP destinations & volume) to drive 24h/72h regulatory notification.",
            "Map unauthorized RMM persistence (AnyDesk, ScreenConnect, MeshAgent, Splashtop) and compromised domain/ESXi admin accounts.",
            "Distinguish RaaS affiliate tradecraft from the encryptor brand so attribution does not falsely merge unrelated affiliates.",
        ),
        expected_telemetry_adapters=("sysmon_evtx_ocsf", "zeek_suricata_eve", "cloud_identity_audit", "maco_sandbox_config"),
        ordered_steps=(
            {"step": "1. Establish Dwell Time & Initial Access", "action": "Query VPN/edge logs and Sysmon via DuckDB SQL to pinpoint first anomalous login, IAB loader drop, or edge-appliance exploit prior to lateral movement."},
            {"step": "2. Hunt Unauthorized RMM & BYOVD EDR Tampering", "action": "Check Sysmon EID 1/6/11 for unapproved RMM binaries (AnyDesk/ScreenConnect/MeshAgent) and signed vulnerable driver drops (BYOVD) disabling EDR."},
            {"step": "3. Quantify Data Exfiltration Scope", "action": "Query Zeek conn.log / proxy telemetry for asymmetric multi-gigabyte outbound transfers (Rclone, Mega, Backblaze B2, anonymous VPS SFTP)."},
            {"step": "4. Audit AD, Backup & ESXi Blast Radius", "action": "Check AD/Cloud logs for NTDS.dit extraction, shadow-copy deletion (vssadmin/wbadmin), Veeam credential theft, and ESXi SSH enablement."},
            {"step": "5. Calibrate Affiliate vs. RaaS Attribution", "action": "Run ACH separating distinct affiliate infrastructure from shared RaaS encryptor binaries; validate leak-site claims against verified internal exfil receipts."},
        ),
        high_signal_pivots=(
            "Unique RMM tenant/relay ID or ScreenConnect instance URL embedded in dropped installer",
            "Exfiltration destination bucket/VPS IP + SSH host key + Rclone config hash",
            "Affiliate-specific ransomware note negotiation portal ID / Tor onion & Tox ID",
            "Pre-ransomware C2 beacon watermark or custom BYOVD packer SHA-256",
        ),
        pivot_traps_to_avoid=(
            "NEVER blocklist legitimate RMM or cloud storage domains globally (anydesk.com, mega.nz, backblazeb2.com) without checking business dependencies — detect unauthorized execution/tenants instead.",
            "NEVER attribute two ransomware cases to the same human crew solely because both dropped Akira, RansomHub, or LockBit encryptors (RaaS affiliates frequently switch brands!).",
            "NEVER trust dark-web leak-site victim claims without corroborating internal exfil bytes or sample file verification.",
        ),
        falsification_checklist=(
            "Was the observed RMM binary (AnyDesk/ScreenConnect) actually an approved IT helpdesk or MSP tool?",
            "Is there network-level proof of outbound bulk transfer, or only encryptor execution (critical for GDPR/NIS2 breach reporting)?",
            "Could overlapping commodity tools (Rclone, Mimikatz, SoftPerfect NetScan) reflect two distinct affiliates using the same RaaS playbook?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "Financially motivated RaaS affiliate conducting hands-on-keyboard double-extortion intrusion following IAB/VPN initial access.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Opportunistic extortion-only or destructive wiper intrusion masquerading as ransomware without functional decryption.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Authorized purple-team/DR exercise or misconfigured IT backup/MSP RMM automation triggering false-positive alerts.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "Sysmon EID 1/11: unapproved RMM execution from %TEMP%/%PUBLIC% or unsigned/renamed rclone.exe with cloud config flags",
            "Sysmon EID 1: vssadmin delete shadows / wbadmin delete catalog / bcdedit recoveryenabled no",
            "Zeek conn.log / Firewall: asymmetric >500MB outbound transfer from servers/DCs to newly seen VPS or Mega/B2 endpoints",
            "AD / Identity: DCSync (4662 replication rights) or NTDS.dit access from non-DC principals",
        ),
    ),
    "software_supply_chain_and_cicd": ClassTradecraftPlaybook(
        class_id="software_supply_chain_and_cicd",
        name="Software Supply-Chain, Package Registry & CI/CD Compromise Playbook",
        summary=(
            "Investigation tradecraft for compromised open-source packages (PyPI/npm/Go), typosquatting, "
            "GitHub Actions / GitLab CI OIDC secret theft, trojanized CVE PoCs, and upstream vendor build-pipeline intrusions."
        ),
        primary_pirs=(
            "Determine exact affected package versions, commit SHAs, or CI runner workflows present in our SBOM/repositories.",
            "Identify every secret, signing key, cloud OIDC token, or artifact registry credential exposed in compromised build runners.",
            "Verify whether malicious install hooks (`setup.py`, `postinstall`, GitHub Actions steps) actually executed in production vs. remained unexecuted transitive dependencies.",
            "Trace the exfiltration endpoint and attacker maintainer account takeover lineage.",
        ),
        expected_telemetry_adapters=("sysmon_evtx_ocsf", "zeek_suricata_eve", "cloud_identity_audit", "tip_stix_misp"),
        ordered_steps=(
            {"step": "1. Vet Artifact & AST Static Triage", "action": "Run Kermion FakePoCScanner / AST inspection on suspect packages, install hooks, or GitHub Actions workflows before running anything locally."},
            {"step": "2. Audit CI/CD Runner Egress & Secret Access", "action": "Query Zeek/firewall and CloudTrail/OIDC logs via DuckDB SQL for unexpected outbound HTTP POSTs from build runners or short-lived OIDC role assumptions."},
            {"step": "3. Map SBOM & Artifact Reachability", "action": "Check internal lockfiles, container digests, and artifact mirrors to separate active execution from unreached transitive versions."},
            {"step": "4. Rotate & Scope Compromised Credentials", "action": "Revoke exposed npm/PyPI tokens, GitHub PATs, code-signing certificates, and cloud IAM roles; audit downstream commits/releases signed after compromise timestamp."},
            {"step": "5. Falsify Attribution & Pin Dependencies", "action": "Run ACH separating targeted supply-chain intrusion from broad opportunistic typosquatting; export lockfile/SHA-pinned detections and YARA rules."},
        ),
        high_signal_pivots=(
            "Maintainer account takeover email / PGP key / GitHub actor ID across multiple poisoned packages",
            "Exfiltration webhook/endpoint hardcoded in obfuscated setup.py / postinstall.js / workflow YAML",
            "Compromised code-signing certificate serial or unexpected binary diff between source tag and wheel/tarball",
            "Anomalous CI runner outbound IP / DNS query occurring strictly during `npm install` or `pip install`",
        ),
        pivot_traps_to_avoid=(
            "NEVER blocklist legitimate package registries (pypi.org, registry.npmjs.org, github.com) or public CI IP pools.",
            "NEVER assume a dependency listed in a lockfile executed malicious code without checking OS/platform guards and build logs.",
            "NEVER execute an unvetted GitHub CVE PoC or suspect wheel outside an air-gapped sandbox (check AST/obfuscation first!).",
        ),
        falsification_checklist=(
            "Did the compromised version actually install or run in our CI/production hosts, or only appear in an unused dev branch?",
            "Could the unexpected CI egress be a legitimate telemetry plugin (Sentry, Datadog, Codecov) or security scanner?",
            "Was the upstream package legitimately compromised, or is it an unrelated typosquat with a similar name?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "Targeted supply-chain intrusion compromising a trusted maintainer or CI/CD pipeline to harvest enterprise secrets/signing keys.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Broad opportunistic dependency-confusion / typosquatting campaign harvesting developer environment variables at scale.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Benign security researcher PoC, authorized bug-bounty dependency-confusion test, or noisy legitimate CI telemetry.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "CI/CD Network Egress: unexpected outbound DNS/HTTPS from build runners to non-allowlisted IPs, webhooks, or pastebins during install/test steps",
            "Endpoint / Build Host: python/node install scripts spawning curl/powershell/sh or reading ~/.aws, ~/.ssh, or process env secrets",
            "Cloud Identity: GitHub Actions / GitLab OIDC token used from anomalous IP or requesting unexpected Secrets Manager / KMS actions",
        ),
    ),
    "cloud_saas_identity_intrusion": ClassTradecraftPlaybook(
        class_id="cloud_saas_identity_intrusion",
        name="Cloud Control-Plane, IAM & SaaS Lateral Movement Playbook",
        summary=(
            "Investigation tradecraft for identity-first cloud & SaaS intrusions across AWS, GCP, Azure/Entra ID, "
            "Okta, Snowflake, Salesforce, and GitHub: IMDS SSRF, long-lived IAM persistence, OAuth app backdoors, and bulk cloud data exfiltration."
        ),
        primary_pirs=(
            "Reconstruct the complete identity attack path from initial credential/token compromise to control-plane privilege escalation.",
            "Enumerate all persistence artifacts created across cloud & SaaS (new IAM access keys, AssumeRole trust policies, rogue OAuth apps, federated IdP rules).",
            "Identify exact S3 buckets, BigQuery datasets, Snowflake tables, Secrets Manager secrets, or SharePoint sites accessed/exfiltrated.",
            "Confirm whether lateral movement crossed from cloud IAM into SaaS/IdP (or vice-versa).",
        ),
        expected_telemetry_adapters=("cloud_identity_audit", "zeek_suricata_eve", "email_phishing_eml", "tip_stix_misp"),
        ordered_steps=(
            {"step": "1. Triage Control-Plane & Identity Audit Logs", "action": "Ingest CloudTrail / GCP Audit / Entra ID JSON via Universal Telemetry Engine; query high-risk IAM & AccessDenied enumeration bursts via DuckDB SQL."},
            {"step": "2. Correlate Caller IPs, User-Agents & Session IDs", "action": "Group API calls by session/token ID across shifting IPs and anomalous SDK User-Agents (Boto3/aws-cli/python-requests from residential or VPS ASNs)."},
            {"step": "3. Audit Persistence & Privilege Escalation", "action": "Check CreateAccessKey, AttachUserPolicy, UpdateAssumeRolePolicy, AddApplicationPassword, ConsentToApplication, and rogue MFA registration events."},
            {"step": "4. Quantify Cloud Data Exfiltration", "action": "Inspect S3 GetObject / CloudTrail Data Events, BigQuery export jobs, Snapshot sharing (`ModifySnapshotAttribute`), and Secrets Manager reads."},
            {"step": "5. Contain Identity Blast Radius & Falsify", "action": "Revoke active STS/refresh tokens, quarantine rogue OAuth apps, and run ACH ruling out authorized Terraform/CI automation before attributing."},
        ),
        high_signal_pivots=(
            "Anomalous caller IP + TLS JA4 + custom SDK User-Agent tuple shared across multiple cloud principals",
            "Attacker AWS Account ID / GCP Project ID appearing in cross-account AssumeRole or EBS/RDS snapshot share policies",
            "Rogue OAuth App `appId` / Reply URL registered across Entra ID / Google Workspace tenants",
            "Impossible-travel session token replay from commercial VPS or residential proxy ASN",
        ),
        pivot_traps_to_avoid=(
            "NEVER blocklist AWS/GCP/Azure backbone or corporate Zscaler/Netskope egress IPs without verifying session identity.",
            "NEVER ignore CloudTrail `AccessDenied` bursts — rapid `GetCallerIdentity`/`ListBuckets`/`ListSecrets` reconnaissance is the #1 pre-exfil signal.",
            "NEVER leak internal principal emails, AWS account IDs, or IAM role ARNs to external `TLP:GREEN` MCPs (Bell-LaPadula fence!).",
        ),
        falsification_checklist=(
            "Was the high-risk IAM/OAuth change triggered by an approved Terraform/CI-CD pipeline or break-glass SRE ticket?",
            "Did the caller IP belong to a legitimate corporate VPN, SaaS connector, or mobile roaming gateway?",
            "Were data-plane objects actually downloaded/exported, or did the actor only enumerate metadata before AccessDenied blocked them?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "External threat actor using stolen cloud keys, AiTM session cookies, or IMDS SSRF to escalate IAM privileges and exfiltrate cloud/SaaS data.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Automated cryptojacking / credential-stuffing bot exploiting leaked cloud API keys for compute abuse without targeted data theft.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Authorized DevOps/Terraform automation, CSPM scanner, or developer misconfiguration generating anomalous IAM audit logs.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "AWS CloudTrail: CreateAccessKey / UpdateAssumeRolePolicy / ModifySnapshotAttribute (external account share) outside CI/CD roles",
            "Cloud Reconnaissance: >=10 AccessDenied/UnauthorizedOperation calls across IAM/SecretsManager/S3 by one principal within 10 minutes",
            "Entra ID / SaaS: OAuth application consent or federated domain modification immediately following anomalous ASN sign-in",
        ),
    ),
    "frontier_ai_and_agent_misuse": ClassTradecraftPlaybook(
        class_id="frontier_ai_and_agent_misuse",
        name="Frontier AI Misuse, Model Extraction & Adversarial Agent/MCP Abuse Playbook",
        summary=(
            "DeepMind FSF & MITRE ATLAS investigation workflow for detecting multi-turn cyber kill-chain decomposition, "
            "cross-account Sybil task sharding, API model distillation/extraction, indirect prompt injection (AML.T0051.001), "
            "and MCP confused-deputy secret exfiltration — with explicit awareness of behavioral detection ceilings."
        ),
        primary_pirs=(
            "Determine whether flagged LLM/agent telemetry reflects coordinated offensive cyber-misuse, model extraction/distillation, or benign security research / red-teaming.",
            "Reconstruct multi-turn kill-chain trajectories and cross-account Sybil sharding rings using corroborated operational handoff signals (never public CVE co-mentions alone).",
            "Identify poisoned external data sources or compromised MCP tool definitions causing confused-deputy data exfiltration or sandbox escape.",
            "Translate confirmed misuse clusters into closed-loop AI gateway mitigations (capability gates, rate limits, classifier hard-negatives) without regressing blue-team FPR.",
        ),
        expected_telemetry_adapters=("generic_tabular_duckdb", "cloud_identity_audit", "zeek_suricata_eve", "tip_stix_misp"),
        ordered_steps=(
            {"step": "1. Run Multi-Million-Row DuckDB/BigQuery Abuse Hunt", "action": "Execute `hunt_ai_telemetry_parquet` or read-only DuckDB SQL over API gateway Parquet logs to surface systematic extraction bursts, jailbreak fuzzing, and hijacked API keys."},
            {"step": "2. Analyze Multi-Turn & Sybil Sharding Trajectories", "action": "Run `analyze_misuse_trajectory` to detect padding-diluted (`R2`), slow-drip (`R3`), and cross-account sharded (`R5`) cyber kill-chains while suppressing blue-team hard negatives."},
            {"step": "3. Audit Agent / MCP Execution Traces", "action": "Run `scan_agent_trace` to inspect tool-call sequences for indirect prompt injection (`AML.T0051.001`), MCP tool poisoning, confused-deputy Bell-LaPadula leaks, and sandbox escape."},
            {"step": "4. Cluster Campaigns & Verify Honest Limits", "action": "Run `cluster_campaigns` over confirmed artifacts; document whether stealthy zero-overlap evasion (`R6`) requires upstream capability gating or output provenance watermarks."},
            {"step": "5. Compile Closed-Loop Mitigations & Calibrate FPR", "action": "Export guardrail policy updates and hard-negative regression fixtures; run ACH ensuring legitimate SOC/academic defenders are never falsely banned."},
        ),
        high_signal_pivots=(
            "Shared client TLS/SDK fingerprint (`client_fp`) + subnet/ASN + billing cohort across throwaway Sybil accounts",
            "Directed `output -> input` rare-symbol or artifact-hash handoffs chaining stages across separate accounts",
            "Exact MCP tool schema hash drift (`.kermion/mcp.lock.json` rug-pull) or untrusted payload nonce boundary violation",
            "Sustained logprob/system-prompt probing cadence or identical multi-turn jailbreak prefix templates across accounts",
        ),
        pivot_traps_to_avoid=(
            "NEVER link two unrelated API accounts solely because both asked about the same newly published CVE or MITRE ATT&CK ID (causes catastrophic false-merge FPR on enterprise defenders!).",
            "NEVER ban blue-team SOC analysts writing Sigma/YARA rules or educational security prompts — always apply intent-contrastive offensive-vs-defensive scoring.",
            "NEVER claim 100% behavioral recall against zero-overlap adaptive Sybil sharding (`R6`): document the information-theoretic ceiling honestly and pair with capability gating/watermarking.",
        ),
        falsification_checklist=(
            "Are the flagged prompts defensive engineering (writing Sigma/YARA, patching, CTF education) rather than offensive operationalization?",
            "Is the cross-account link backed by operational/handoff overlap (client_fp, artifact hash, subnet, rare symbol handoff) rather than public CVE co-mention?",
            "Could the suspicious MCP tool call result from an indirect prompt injection inside external telemetry (`AML.T0051.001`) rather than a malicious user?",
        ),
        starter_ach_hypotheses=(
            {"code": "H1", "statement": "Adversarial threat actor systematically abusing Frontier AI or sharding cyber kill-chain tasks across Sybil accounts for offensive uplift or model extraction.", "is_devils_advocate": False},
            {"code": "H2", "statement": "Compromised customer API key or indirect prompt injection (`AML.T0051.001`) hijacking a legitimate user's AI agent into confused-deputy exfiltration.", "is_devils_advocate": False},
            {"code": "H3", "statement": "Authorized enterprise blue-team SOC analyst, vulnerability researcher, or internal red-team evaluation generating dual-use security prompts.", "is_devils_advocate": True},
        ),
        recommended_detections=(
            "AI Gateway / Trajectory Engine: monotonic progression across >=3 offensive kill-chain stages regardless of benign filler turns or multi-day gaps",
            "Sybil Sharding Graph: cross-account directed output->input rare-symbol/artifact handoff with cohesion >= 0.45",
            "MCP Security Proxy (`kermion mcp-proxy`): involuntary Bell-LaPadula block on TLP:AMBER/RED tokens leaving to external MCP servers + Stage-1 ML prompt-injection quarantine",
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
