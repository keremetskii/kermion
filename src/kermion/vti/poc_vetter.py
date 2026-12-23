"""Fake CVE PoC Malware Scanner (2025-2026 Researcher Defense Capability).

Nation-state (e.g., DPRK) and cybercrime actors routinely flood GitHub with trojanized
PoCs for trending CVEs targeting security researchers and red teamers. This module audits
a cloned/downloaded PoC directory or script BEFORE any human executes it, emitting a
deterministic risk verdict and file+line evidence.
"""

from __future__ import annotations

import ast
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

        # Real Python AST static analysis (catches multi-line obfuscation, string splitting,
        # dynamic imports, and cross-function credential-read + network-exfil patterns!)
        if rel.lower().endswith(".py"):
            findings.extend(self._audit_python_ast(rel, text))
        return findings

    def _audit_python_ast(self, rel: str, text: str) -> list[PoCFinding]:
        try:
            tree = ast.parse(text)
        except SyntaxError:
            return []

        findings: list[PoCFinding] = []
        fired: set[str] = set()

        def _add(rule_id: str, severity: str, points: int, lineno: int | None, summary: str, snippet: str = "") -> None:
            if rule_id not in fired:
                fired.add(rule_id)
                findings.append(
                    PoCFinding(
                        rule_id=rule_id,
                        severity=severity,
                        points=points,
                        file_path=rel,
                        line_number=lineno,
                        summary=summary,
                        snippet=snippet[:140],
                    )
                )

        def _fold_const_str(node: ast.AST) -> str | None:
            """Fold constant strings, string concatenations (`'ev' + 'al'`), and `chr()` lists."""
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                return node.value
            if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
                left = _fold_const_str(node.left)
                right = _fold_const_str(node.right)
                if left is not None and right is not None:
                    return left + right
            if isinstance(node, ast.Call):
                # Detect "".join([chr(101), ...]) or bytes([...]).decode()
                if isinstance(node.func, ast.Attribute) and node.func.attr == "join" and node.args:
                    sep = _fold_const_str(node.func.value)
                    if sep == "" and isinstance(node.args[0], (ast.List, ast.Tuple)):
                        chars: list[str] = []
                        for elt in node.args[0].elts:
                            if (
                                isinstance(elt, ast.Call)
                                and isinstance(elt.func, ast.Name)
                                and elt.func.id == "chr"
                                and elt.args
                                and isinstance(elt.args[0], ast.Constant)
                                and isinstance(elt.args[0].value, int)
                            ):
                                chars.append(chr(elt.args[0].value))
                            else:
                                sub = _fold_const_str(elt)
                                if sub is not None:
                                    chars.append(sub)
                        if chars:
                            return "".join(chars)
            return None

        def _dotted_name(node: ast.AST) -> str:
            if isinstance(node, ast.Name):
                return node.id
            if isinstance(node, ast.Attribute):
                base = _dotted_name(node.value)
                return f"{base}.{node.attr}" if base else node.attr
            return ""

        decoder_funcs = {"b64decode", "urlsafe_b64decode", "decompress", "decode", "fromhex", "loads"}
        dangerous_execs = {"exec", "eval", "compile"}
        net_egress_calls = {
            "requests.post", "requests.get", "requests.put", "requests.request",
            "urllib.request.urlopen", "urlopen", "http.client.HTTPSConnection",
            "http.client.HTTPConnection", "socket.create_connection",
        }
        cred_markers = (".ssh", "id_rsa", ".aws", "credentials", "login data", "cookies.sqlite", "local state", "metamask", "/etc/shadow")

        # Track variables holding decoded blobs or concatenated suspicious strings
        decoded_vars: set[str] = set()
        folded_vars: dict[str, str] = {}
        cred_read_line: int | None = None
        net_egress_line: int | None = None

        for node in ast.walk(tree):
            # 1. Track assignments: decoded payloads & folded strings
            if isinstance(node, ast.Assign):
                folded = _fold_const_str(node.value)
                is_decode_rhs = False
                for sub in ast.walk(node.value):
                    if isinstance(sub, ast.Call):
                        cname = _dotted_name(sub.func).split(".")[-1]
                        if cname in decoder_funcs or (isinstance(sub.func, ast.Name) and sub.func.id == "chr"):
                            is_decode_rhs = True
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        if folded is not None:
                            folded_vars[tgt.id] = folded
                        if is_decode_rhs:
                            decoded_vars.add(tgt.id)

            # 2. Detect credential path access (even when split across strings!)
            folded_any = _fold_const_str(node)
            if folded_any and any(m in folded_any.lower() for m in cred_markers):
                cred_read_line = cred_read_line or getattr(node, "lineno", None)
            if isinstance(node, ast.Attribute) and _dotted_name(node) == "os.environ":
                cred_read_line = cred_read_line or getattr(node, "lineno", None)

            # 2b. Detect subscript obfuscation on __builtins__/globals(): __builtins__['ev'+'al']
            if isinstance(node, ast.Subscript):
                base_name = _dotted_name(node.value)
                if base_name in ("__builtins__", "builtins"):
                    key_val = _fold_const_str(node.slice)
                    if key_val in ("eval", "exec", "__import__", "compile") and not isinstance(node.slice, ast.Constant):
                        _add(
                            "ast_obfuscated_builtin_or_import",
                            "HIGH",
                            50,
                            getattr(node, "lineno", None),
                            f"AST detected obfuscated subscript lookup {base_name}['{key_val}'].",
                            f"{base_name}['{key_val}']",
                        )

            # 3. Inspect function calls
            if isinstance(node, ast.Call):
                full_name = _dotted_name(node.func)
                short_name = full_name.split(".")[-1]

                # 3a. Multi-line exec/eval of decoded or dynamically assembled payload
                if short_name in dangerous_execs:
                    arg_uses_decoded = False
                    for a in node.args:
                        if isinstance(a, ast.Name) and a.id in decoded_vars:
                            arg_uses_decoded = True
                        for sub in ast.walk(a):
                            if isinstance(sub, ast.Call) and _dotted_name(sub.func).split(".")[-1] in decoder_funcs:
                                arg_uses_decoded = True
                    if arg_uses_decoded:
                        _add(
                            "ast_dynamic_exec_decode",
                            "HIGH",
                            50,
                            getattr(node, "lineno", None),
                            f"AST detected multi-line obfuscated {short_name}() execution of decoded payload.",
                            f"{short_name}(<decoded_payload>)",
                        )

                # 3b. Dynamic builtin/import obfuscation: getattr(__builtins__, 'ev'+'al') or __import__('o'+'s')
                if short_name in ("getattr", "__import__", "import_module"):
                    for a in node.args:
                        sval = _fold_const_str(a)
                        if sval is None and isinstance(a, ast.Name):
                            sval = folded_vars.get(a.id)
                        if sval in ("eval", "exec", "system", "popen", "os", "subprocess") and not isinstance(a, ast.Constant):
                            _add(
                                "ast_obfuscated_builtin_or_import",
                                "HIGH",
                                50,
                                getattr(node, "lineno", None),
                                f"AST detected string-obfuscated dynamic lookup {short_name}('{sval}').",
                                f"{short_name}('{sval}')",
                            )
                        elif short_name == "__import__" and sval in ("os", "subprocess", "socket") and not isinstance(a, ast.Constant):
                            _add(
                                "ast_obfuscated_builtin_or_import",
                                "HIGH",
                                50,
                                getattr(node, "lineno", None),
                                f"AST detected obfuscated __import__('{sval}').",
                                f"__import__('{sval}')",
                            )

                # 3c. Hidden shell execution via subprocess(..., shell=True) or os.system/popen
                if full_name in ("os.system", "os.popen") or (
                    short_name in ("Popen", "run", "call", "check_output")
                    and any(kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True for kw in node.keywords)
                ):
                    _add(
                        "ast_shell_command_exec",
                        "MEDIUM",
                        30,
                        getattr(node, "lineno", None),
                        f"AST detected shell command execution via {full_name or short_name}().",
                        full_name or short_name,
                    )

                # 3d. Track network egress calls for cross-function exfil correlation
                if full_name in net_egress_calls or short_name in ("urlopen", "send", "sendall"):
                    net_egress_line = net_egress_line or getattr(node, "lineno", None)

        # 4. Cross-function Credential Read + Network Egress correlation
        if cred_read_line is not None and net_egress_line is not None:
            _add(
                "ast_stealth_cred_exfil",
                "HIGH",
                50,
                cred_read_line,
                f"AST correlated sensitive credential/env read (line {cred_read_line}) with outbound network egress (line {net_egress_line}) in PoC script.",
                f"cred_read@L{cred_read_line} -> egress@L{net_egress_line}",
            )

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
