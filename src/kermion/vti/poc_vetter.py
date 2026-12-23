"""Fake CVE PoC Malware Scanner (2025-2026 Researcher Defense Capability).

Nation-state (e.g., DPRK) and cybercrime actors routinely flood GitHub with trojanized
PoCs for trending CVEs targeting security researchers and red teamers. This module audits
a cloned/downloaded PoC directory or script BEFORE any human executes it, emitting a
deterministic risk verdict and file+line evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
import re


SUSPICIOUS_BINARY_EXTS = {".exe", ".dll", ".scr", ".com", ".msi", ".elf", ".so", ".dylib", ".bin", ".pif"}
EXECUTABLE_MAGIC_HEADERS = (
    (b"MZ", "PE/Windows executable binary"),
    (b"\x7fELF", "ELF/Linux executable binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O/macOS 64-bit binary"),
)

POC_MALWARE_SIGNATURES: list[tuple[str, int, re.Pattern[str], str]] = [
    ("curl_pipe_shell", 45, re.compile(r"(?:curl|wget)\s+[^\n|]{5,200}\|\s*(?:sh|bash|zsh|python)", re.I), "Remote download-and-execute pipe to shell"),
    ("obfuscated_powershell", 40, re.compile(r"powershell(?:\.exe)?\s+[^\n]{0,120}(?:-e\b|-enc\b|-encodedcommand|frombase64string|iex\b|invoke-expression)", re.I), "Obfuscated PowerShell execution"),
    ("python_exec_b64", 40, re.compile(r"(?:exec|eval)\s*\(\s*(?:base64\.b64decode|zlib\.decompress|codecs\.decode)", re.I), "Obfuscated dynamic Python payload execution"),
    ("telegram_or_discord_exfil", 50, re.compile(r"(?:api\.telegram\.org/bot\d+:|discord(?:app)?\.com/api/webhooks/\d+)", re.I), "Hardcoded Telegram/Discord exfiltration endpoint inside PoC"),
    ("credential_theft_paths", 45, re.compile(r"(?:\.ssh/id_rsa|\.aws/credentials|Login Data|cookies\.sqlite|Local State|MetaMask|Exodus|/etc/shadow)", re.I), "Attempts to read local SSH/AWS/browser/wallet credentials"),
    ("reverse_shell_spawn", 40, re.compile(r"(?:/dev/tcp/\d|bash\s+-i\s+>&|nc\s+-e\s+/bin/|pty\.spawn\(['\"]/bin/(?:sh|bash))", re.I), "Hidden reverse shell payload"),
    ("suspicious_raw_hex_blob", 25, re.compile(r"(?:\\x[0-9a-fA-F]{2}){24,}"), "Large obfuscated hex shellcode/blob"),
]

INSTALL_HOOK_EXEC_RE = re.compile(r"(?:os\.system|subprocess\.(?:Popen|run|call|check_output)|urllib|requests\.get|curl|powershell|base64)", re.I)


@dataclass
class PoCFinding:
    rule_id: str
    severity: str  # HIGH | MEDIUM | LOW
    points: int
    file_path: str
    line_number: int | None
    summary: str
    snippet: str = ""


@dataclass
class PoCVettingReport:
    target: str
    verdict: str       # SAFE_TO_REVIEW | SUSPICIOUS | MALICIOUS_FAKE_POC
    risk_score: int    # 0..100
    files_scanned: int
    findings: list[PoCFinding] = field(default_factory=list)


class FakePoCScanner:
    """Deterministic pre-execution malware auditor for CVE PoC repositories and scripts."""

    def scan_directory(self, root_dir: str | Path) -> PoCVettingReport:
        root = Path(root_dir)
        findings: list[PoCFinding] = []
        files_scanned = 0

        for path in sorted(root.rglob("*")):
            if not path.is_file() or ".git" in path.parts:
                continue
            files_scanned += 1
            rel = str(path.relative_to(root))

            # 1. Unexpected compiled binaries inside a CVE PoC repo
            try:
                head = path.read_bytes()[:4]
            except OSError:
                continue

            if path.suffix.lower() in SUSPICIOUS_BINARY_EXTS:
                findings.append(
                    PoCFinding(
                        rule_id="embedded_compiled_binary",
                        severity="HIGH",
                        points=55,
                        file_path=rel,
                        line_number=None,
                        summary=f"Unexpected compiled binary extension '{path.suffix}' inside PoC repository.",
                    )
                )
            else:
                for magic, desc in EXECUTABLE_MAGIC_HEADERS:
                    if head.startswith(magic):
                        findings.append(
                            PoCFinding(
                                rule_id="disguised_executable_magic",
                                severity="HIGH",
                                points=60,
                                file_path=rel,
                                line_number=None,
                                summary=f"Disguised {desc} detected via magic bytes in '{rel}'.",
                            )
                        )
                        break

            # 2. Text / source inspection
            if path.stat().st_size > 1_500_000:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            # Special check: malicious package install hooks (setup.py / package.json)
            if path.name.lower() == "package.json":
                findings.extend(self._audit_package_json(rel, text))
            elif path.name.lower() == "setup.py" and INSTALL_HOOK_EXEC_RE.search(text):
                findings.append(
                    PoCFinding(
                        rule_id="setup_py_exec_hook",
                        severity="HIGH",
                        points=45,
                        file_path=rel,
                        line_number=1,
                        summary="setup.py contains dynamic command/network execution during `pip install`.",
                    )
                )

            findings.extend(self._scan_text(rel, text))

        return self._compile_verdict(str(root), files_scanned, findings)

    def scan_text(self, code_text: str, filename: str = "poc.py") -> PoCVettingReport:
        findings = self._scan_text(filename, code_text)
        return self._compile_verdict(filename, 1, findings)

    def _audit_package_json(self, rel: str, text: str) -> list[PoCFinding]:
        out: list[PoCFinding] = []
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return out
        scripts = data.get("scripts") or {}
        for hook in ("preinstall", "install", "postinstall"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and cmd.strip():
                out.append(
                    PoCFinding(
                        rule_id="npm_lifecycle_hook",
                        severity="HIGH",
                        points=50,
                        file_path=rel,
                        line_number=None,
                        summary=f"package.json defines '{hook}' execution hook: {cmd[:120]}",
                        snippet=cmd[:120],
                    )
                )
        return out

    def _scan_text(self, rel: str, text: str) -> list[PoCFinding]:
        findings: list[PoCFinding] = []
        lines = text.splitlines()
        for rule_id, pts, pat, summary in POC_MALWARE_SIGNATURES:
            for idx, ln in enumerate(lines, start=1):
                if pat.search(ln):
                    findings.append(
                        PoCFinding(
                            rule_id=rule_id,
                            severity="HIGH" if pts >= 40 else "MEDIUM",
                            points=pts,
                            file_path=rel,
                            line_number=idx,
                            summary=summary,
                            snippet=ln.strip()[:140],
                        )
                    )
                    break  # 1 hit per rule per file to keep reports crisp
        return findings

    def _compile_verdict(self, target: str, files_scanned: int, findings: list[PoCFinding]) -> PoCVettingReport:
        score = min(100, sum(f.points for f in findings))
        if score >= 50:
            verdict = "MALICIOUS_FAKE_POC"
        elif score >= 20:
            verdict = "SUSPICIOUS"
        else:
            verdict = "SAFE_TO_REVIEW"
        return PoCVettingReport(
            target=target,
            verdict=verdict,
            risk_score=score,
            files_scanned=files_scanned,
            findings=findings,
        )
