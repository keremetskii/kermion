"""Purple Team Adversary Emulation Compiler & PEAK/TaHiTI Threat Hunting Hypothesis Cards (CF-053).

Turns any Kermion CTI investigation directly into:
1. Safe, runnable **Atomic Red Team** YAML validation tests (verifying whether EDR/SIEM catches
   the adversary's observed techniques).
2. Structured **Splunk PEAK (ABLE) / TaHiTI Threat Hunting Hypothesis Cards** with pre-built
   KQL/SPL hunt queries, benign baseline exclusions, and falsification criteria.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .models import EntityType, HygieneAction
from .storage import DualGraphStore


ATOMIC_BLUEPRINTS: dict[str, dict[str, str]] = {
    "T1059.001": {
        "name": "Safe PowerShell Encoded Command Emulation (Telemetry Verification)",
        "platform": "windows",
        "command": 'powershell.exe -NoProfile -NonInteractive -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAEMAcgBvAHMAcwBmAGkAeAAtAFAAdQByAHAAbABlAC0AVABlAHMAdAAiAA==',
        "expected_telemetry": "Windows PowerShell EID 4104 (Script Block Logging) + Sysmon EID 1 (ProcessCreate)",
        "hunt_kql": 'DeviceProcessEvents | where FileName =~ "powershell.exe" and ProcessCommandLine has_any ("-enc", "-EncodedCommand", "FromBase64String")',
        "hunt_spl": 'index=* sourcetype="WinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104 ("FromBase64String" OR "IEX")',
        "benign_exclusions": "Exclude signed SCCM/MECM, Intune Management Extension, and IT backup scripts by ParentProcessName.",
    },
    "T1566.002": {
        "name": "Simulated DNS Lookup to Safe Canary Phishing Domain",
        "platform": "windows,linux,macos",
        "command": "nslookup kermion-canary-phish.example.invalid",
        "expected_telemetry": "Corporate DNS Resolver logs + Sysmon EID 22 (DNSEvent) + Web Proxy",
        "hunt_kql": "DeviceNetworkEvents | where ActionType == 'DnsConnectionInspected' | summarize dcount(RemoteUrl) by DeviceName",
        "hunt_spl": 'index=* sourcetype="dns" | stats count dc(query) by src_ip',
        "benign_exclusions": "Exclude internal vulnerability scanners and approved email link-rewriting sandboxes.",
    },
    "T1555.003": {
        "name": "Simulated Browser Credential Store Read Probe (Harmless Canary File)",
        "platform": "windows",
        "command": 'python -c "open(\'kermion_browser_canary_Login_Data.tmp\', \'w\').write(\'test\')"',
        "expected_telemetry": "EDR File Access telemetry on `\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data` by non-browser process",
        "hunt_kql": 'DeviceFileEvents | where FolderPath has_any ("Chrome\\\\User Data", "Edge\\\\User Data") and FileName in ("Login Data", "Local State") and InitiatingProcessFileName !in ("chrome.exe", "msedge.exe")',
        "hunt_spl": 'index=* sourcetype="sysmon" EventCode=11 TargetFilename="*Login Data*" NOT Image="*chrome.exe"',
        "benign_exclusions": "Exclude authorized endpoint backup agents and browser updater binaries.",
    },
    "T1204.004": {
        "name": "ClickFix Clipboard-to-Run Execution Hunt",
        "platform": "windows",
        "command": 'echo "Simulate Win+R -> mshta/powershell telemetry check in isolated lab only"',
        "expected_telemetry": "Sysmon EID 1 where ParentImage is `explorer.exe` spawning `mshta.exe` or `powershell.exe` with URL args",
        "hunt_kql": 'DeviceProcessEvents | where InitiatingProcessFileName =~ "explorer.exe" and FileName in~ ("mshta.exe", "powershell.exe", "cmd.exe") and ProcessCommandLine has_any ("http://", "https://", "curl")',
        "hunt_spl": 'index=* sourcetype="sysmon" EventCode=1 ParentImage="*\\explorer.exe" (Image="*\\mshta.exe" OR Image="*\\powershell.exe") CommandLine="*http*"',
        "benign_exclusions": "Exclude internal helpdesk remote-support launchers.",
    },
}


@dataclass
class HuntingHypothesisCard:
    card_id: str
    technique_id: str
    actor_behavior_location_evidence: str  # PEAK ABLE statement
    expected_telemetry: str
    hunt_kql: str
    hunt_spl: str
    benign_exclusions: str
    falsification_criteria: str


@dataclass
class PurpleTeamPackage:
    investigation_id: str
    atomic_red_team_yaml: str
    hunt_cards: list[HuntingHypothesisCard] = field(default_factory=list)


def compile_purple_team_package(store: DualGraphStore, investigation_id: str) -> PurpleTeamPackage:
    """Generate safe Atomic Red Team YAML + PEAK/TaHiTI Hunt Cards directly from Dual-Graph TTPs."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation {investigation_id} not found.")

    entities = store.get_investigation_entities(inv.id)
    ttps = sorted({e.canonical_value.upper() for e in entities if e.entity_type == EntityType.ATTACK_PATTERN})
    clean_domains = [e.canonical_value for e in entities if e.entity_type == EntityType.DOMAIN and e.hygiene_status == HygieneAction.ALLOW]

    yaml_lines = [
        f"# Kermion Safe Adversary Emulation Plan — {inv.title}",
        f"# Investigation ID: {inv.id} | TLP: {inv.tlp_level.value}",
        "attack_technique_suite:",
    ]
    cards: list[HuntingHypothesisCard] = []

    for idx, tid in enumerate(ttps, start=1):
        bp = ATOMIC_BLUEPRINTS.get(
            tid,
            {
                "name": f"Control Validation Check for {tid}",
                "platform": "windows,linux",
                "command": f'echo "Validate detection rule telemetry for {tid} in isolated purple-team lab"',
                "expected_telemetry": f"EDR / SIEM telemetry mapped to MITRE ATT&CK {tid}",
                "hunt_kql": f"// Pivot hunt for {tid} artifacts observed in {inv.id[:8]}",
                "hunt_spl": f'index=* "{tid}"',
                "benign_exclusions": "Baseline against known administrative automation accounts.",
            },
        )
        yaml_lines.extend([
            f"  - technique_id: {tid}",
            f"    name: '{bp['name']}'",
            f"    supported_platforms: [{bp['platform']}]",
            f"    expected_telemetry: '{bp['expected_telemetry']}'",
            "    executor:",
            "      name: command_prompt",
            f"      command: '{bp['command']}'",
        ])

        domain_note = f" (linked infra: {', '.join(clean_domains[:3])})" if clean_domains else ""
        cards.append(
            HuntingHypothesisCard(
                card_id=f"HUNT-{inv.id[:6]}-{idx:02d}",
                technique_id=tid,
                actor_behavior_location_evidence=(
                    f"ABLE: Threat cluster from '{inv.title}' executes {tid}{domain_note} across endpoints/network; "
                    f"evidence expected in {bp['expected_telemetry']}."
                ),
                expected_telemetry=bp["expected_telemetry"],
                hunt_kql=bp["hunt_kql"],
                hunt_spl=bp["hunt_spl"],
                benign_exclusions=bp["benign_exclusions"],
                falsification_criteria=(
                    f"Confirm {bp['expected_telemetry']} log ingestion is active on >=95% hosts before concluding "
                    "Verified Absence (distinguish Verified Absence from Visibility Gap)."
                ),
            )
        )

    return PurpleTeamPackage(
        investigation_id=inv.id,
        atomic_red_team_yaml="\n".join(yaml_lines) + "\n",
        hunt_cards=cards,
    )
