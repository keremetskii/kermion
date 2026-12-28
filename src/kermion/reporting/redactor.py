"""Bell-LaPadula TLP Downgrade & Regulatory Sharing Redactor (CF-092).

Solves Pain Point P7 (Regulatory & ISAC Sharing Friction):
  Deterministically sanitizes an internal `TLP:AMBER`, `TLP:AMBER+STRICT`, or `TLP:RED`
  investigation down to a shareable `TLP:GREEN` or `TLP:CLEAR` ISAC / **NIS2 (24h Early
  Warning / 72h Incident Notification)** bundle — automatically redacting EVERY registered
  `tlp_sensitive_values` entry AND internal RFC1918/metadata/private host tokens across ALL
  8 obfuscation encodings:
    1. Plaintext (case-insensitive)
    2. Defanged (`[.]`, `[@]`, `(.)`)
    3. Single URL-encoded (`%2e`, `%40`)
    4. Double URL-encoded (`%252e`, `%2540`)
    5. Standard Base64 (original / lower / upper case, padded & unpadded)
    6. URL-safe Base64 (original / lower / upper case, padded & unpadded)
    7. Hex encoding (original / lower / upper case)
    8. Zero-width Unicode smuggling (`\\u200b-\\u200f\\u2060\\ufeff\\u00ad`)

  Every sanitized export runs a **fail-closed residual leak self-check** using
  `SensitiveValueIndex` and emits a cryptographic **Redaction Certificate** (SHA-256 of
  original snapshot vs. sanitized bundle, token redaction counts, and verified 0 residual leaks).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
import re
from typing import Any
from urllib.parse import quote

from ..decay import IOCDecayEngine
from ..mcp_registry import SensitiveValueIndex, TLP_RANK, decode_embedded_encoded_blobs
from ..models import EntityType, HygieneAction, TLPLevel, canonical_json_sha256
from ..policy import is_plain_rfc1918_ipv4, unwrap_embedded_ipv4
from ..storage import DualGraphStore
from .generator import compile_factsheet_from_store


_ZERO_WIDTH_RE = re.compile(r"[\u200b\u200c\u200d\u200e\u200f\u2060\ufeff\u00ad]")
_IPV4_SCAN_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_DECODED_IPV4_SCAN_RE = re.compile(
    r"(?<!\d)(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?!\d)"
)
_DEFANGED_IPV4_RE = re.compile(r"\b\d{1,3}(?:\[\.\]|\(\.\))\d{1,3}(?:\[\.\]|\(\.\))\d{1,3}(?:\[\.\]|\(\.\))\d{1,3}\b")
_INTERNAL_HOST_RE = re.compile(r"\b[A-Za-z0-9_-]{2,40}\.(?:internal|local|corp|lan|intranet)\b", re.I)


def _generate_all_encoding_variants(token: str) -> list[str]:
    """Generate all 8 encoding variants for a sensitive token so redaction achieves 0 residual leaks."""
    raw = token.strip()
    if len(raw) < 4:
        return []
    variants: set[str] = set()
    case_forms = {raw, raw.lower(), raw.upper()}

    for form in case_forms:
        variants.add(form)
        # Defanged forms
        variants.add(form.replace(".", "[.]").replace("@", "[@]"))
        variants.add(form.replace(".", "(.)").replace("@", "(@)"))
        # Single & double URL encoding (safe="" encodes dots, @, colons, slashes, hyphens where needed)
        u1_full = quote(form, safe="")
        u1_dot = form.replace(".", "%2e").replace("@", "%40")
        u1_dot_up = form.replace(".", "%2E").replace("@", "%40")
        variants.update({u1_full, u1_dot, u1_dot_up})
        variants.update({quote(u1_full, safe=""), u1_dot.replace("%", "%25"), u1_dot_up.replace("%", "%25")})
        # Standard & URL-safe Base64 (padded and unpadded)
        b_bytes = form.encode("utf-8")
        b64_std = base64.b64encode(b_bytes).decode("ascii")
        b64_url = base64.urlsafe_b64encode(b_bytes).decode("ascii")
        variants.update({b64_std, b64_std.rstrip("="), b64_url, b64_url.rstrip("=")})
        # Hex (lower & upper)
        hx = b_bytes.hex()
        variants.update({hx, hx.upper()})

    # Longest first so partial unpadded substrings don't shadow longer padded tokens
    return sorted((v for v in variants if len(v) >= 4), key=len, reverse=True)


class BellLaPadulaRedactor:
    """Deterministic multi-encoding text & JSON sanitizer with fail-closed leak verification."""

    def __init__(self, sensitive_tokens: list[str], *, source_tlp: TLPLevel = TLPLevel.AMBER) -> None:
        cleaned = sorted({t.strip() for t in sensitive_tokens if len(t.strip()) >= 4}, key=len, reverse=True)
        self.sensitive_tokens = cleaned
        self.source_tlp = source_tlp
        self._verify_index = SensitiveValueIndex()
        self._variant_patterns: list[tuple[str, re.Pattern[str]]] = []

        for idx, tok in enumerate(self.sensitive_tokens, start=1):
            self._verify_index.register(tok, source_tlp)
            placeholder = f"[REDACTED_SENSITIVE_{idx:02d}]"
            variants = _generate_all_encoding_variants(tok)
            if variants:
                pat = re.compile("|".join(re.escape(v) for v in variants), re.I)
                self._variant_patterns.append((placeholder, pat))

    def redact_text(self, text: str) -> tuple[str, int]:
        """Strip zero-width obfuscation, redact all 8 token encodings, and scrub non-public IPs."""
        if not text:
            return text, 0
        # 1. Strip invisible zero-width Unicode characters (prevents smuggling splits!)
        out, zw_hits = _ZERO_WIDTH_RE.subn("", text)
        total_redactions = zw_hits

        # 2. Replace all registered sensitive tokens across all encoding variants
        for placeholder, pat in self._variant_patterns:
            out, n = pat.subn(placeholder, out)
            total_redactions += n

        # 2b. Decode candidate Base64/Hex blobs to catch 1- and 2-byte offset-shift smuggling
        #     (e.g., base64("X" + sensitive_token) or base64("10.42.8.15"))
        low_sensitive = [t.lower() for t in self.sensitive_tokens]
        defanged_sensitive = [t.replace(".", "[.]").replace("@", "[@]") for t in low_sensitive]
        blobs_to_redact: set[str] = set()
        for raw_cand, _, decoded_low in decode_embedded_encoded_blobs(out):
            if any(tok in decoded_low for tok in low_sensitive) or any(
                dtok != tok and dtok in decoded_low for tok, dtok in zip(low_sensitive, defanged_sensitive)
            ):
                blobs_to_redact.add(raw_cand)
                continue
            for ip_m in _DECODED_IPV4_SCAN_RE.findall(decoded_low):
                try:
                    ip_obj = ipaddress.ip_address(ip_m)
                except ValueError:
                    continue
                emb, emb_kind = unwrap_embedded_ipv4(ip_obj)
                if (
                    (emb is not None and emb_kind is not None)
                    or is_plain_rfc1918_ipv4(ip_obj)
                    or ip_obj.is_loopback
                    or ip_obj.is_link_local
                    or ip_m == "169.254.169.254"
                ):
                    blobs_to_redact.add(raw_cand)
                    break
        for bad_blob in sorted(blobs_to_redact, key=len, reverse=True):
            if bad_blob in out:
                count_b = out.count(bad_blob)
                out = out.replace(bad_blob, "[REDACTED_ENCODED_SENSITIVE]")
                total_redactions += count_b

        # 3. Scrub any remaining raw or defanged RFC1918 / loopback / link-local / metadata IPv4s
        def _scrub_ip(match: re.Match[str]) -> str:
            nonlocal total_redactions
            raw_m = match.group(0)
            refanged = raw_m.replace("[.]", ".").replace("(.)", ".")
            try:
                ip_obj = ipaddress.ip_address(refanged)
            except ValueError:
                return raw_m
            emb, emb_kind = unwrap_embedded_ipv4(ip_obj)
            if (
                (emb is not None and emb_kind is not None)
                or is_plain_rfc1918_ipv4(ip_obj)
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or refanged == "169.254.169.254"
            ):
                total_redactions += 1
                return "[REDACTED_INTERNAL_IP]"
            return raw_m

        out = _DEFANGED_IPV4_RE.sub(_scrub_ip, out)
        out = _IPV4_SCAN_RE.sub(_scrub_ip, out)

        # 4. Scrub obvious internal corporate FQDNs (.internal/.local/.corp/.lan)
        out, host_n = _INTERNAL_HOST_RE.subn("[REDACTED_INTERNAL_HOST]", out)
        total_redactions += host_n
        return out, total_redactions

    def redact_obj(self, obj: Any) -> tuple[Any, int]:
        if isinstance(obj, str):
            return self.redact_text(obj)
        if isinstance(obj, list):
            new_l = []
            tot = 0
            for item in obj:
                ri, c = self.redact_obj(item)
                new_l.append(ri)
                tot += c
            return new_l, tot
        if isinstance(obj, dict):
            new_d: dict[str, Any] = {}
            tot = 0
            for k, v in obj.items():
                rk, ck = self.redact_text(str(k))
                rv, cv = self.redact_obj(v)
                new_d[rk] = rv
                tot += ck + cv
            return new_d, tot
        return obj, 0

    def verify_zero_residual_leaks(self, payload: Any, target_tlp: TLPLevel) -> tuple[bool, list[str]]:
        """Fail-closed residual check confirming ZERO sensitive tokens or RFC1918 IPs survive."""
        highest, findings = self._verify_index.inspect_arguments({"sanitized_bundle": payload})
        violations: list[str] = []
        if TLP_RANK[highest] > TLP_RANK[target_tlp] and findings:
            violations.extend(f"SENSITIVE_TOKEN_LEAK: {f}" for f in findings)

        serialized = json.dumps(payload, ensure_ascii=False)
        for m in _IPV4_SCAN_RE.findall(serialized):
            try:
                ip_obj = ipaddress.ip_address(m)
            except ValueError:
                continue
            if is_plain_rfc1918_ipv4(ip_obj) or ip_obj.is_loopback or ip_obj.is_link_local or m == "169.254.169.254":
                violations.append(f"RESIDUAL_INTERNAL_IP: {m}")
        for _, enc_kind, decoded_low in decode_embedded_encoded_blobs(serialized):
            for m in _DECODED_IPV4_SCAN_RE.findall(decoded_low):
                try:
                    ip_obj = ipaddress.ip_address(m)
                except ValueError:
                    continue
                if is_plain_rfc1918_ipv4(ip_obj) or ip_obj.is_loopback or ip_obj.is_link_local or m == "169.254.169.254":
                    violations.append(f"RESIDUAL_ENCODED_INTERNAL_IP ({enc_kind}): {m}")
        return len(violations) == 0, violations


@dataclass
class SanitizedShareBundleResult:
    investigation_id: str
    original_tlp: str
    target_tlp: str
    share_profile: str  # isac_share | nis2_24h | nis2_72h
    redactions_applied: int
    sensitive_tokens_enforced: int
    residual_leak_check_passed: bool
    redaction_certificate: dict[str, Any]
    sanitized_brief_md: str
    sanitized_payload: dict[str, Any] = field(default_factory=dict)
    written_dir: str | None = None

    def to_dict(self, *, include_payload: bool = True) -> dict[str, Any]:
        out: dict[str, Any] = {
            "investigation_id": self.investigation_id,
            "original_tlp": self.original_tlp,
            "target_tlp": self.target_tlp,
            "share_profile": self.share_profile,
            "redactions_applied": self.redactions_applied,
            "sensitive_tokens_enforced": self.sensitive_tokens_enforced,
            "residual_leak_check_passed": self.residual_leak_check_passed,
            "redaction_certificate": self.redaction_certificate,
            "sanitized_brief_md": self.sanitized_brief_md,
            "written_dir": self.written_dir,
        }
        if include_payload:
            out["sanitized_payload"] = self.sanitized_payload
        return out


def export_sanitized_share_bundle(
    store: DualGraphStore,
    investigation_id: str,
    *,
    target_tlp: TLPLevel = TLPLevel.GREEN,
    share_profile: str = "isac_share",  # isac_share | nis2_24h | nis2_72h
    extra_sensitive_tokens: list[str] | None = None,
    out_dir: str | Path | None = None,
) -> SanitizedShareBundleResult:
    """Deterministically downgrade an internal AMBER/RED case to a sanitized GREEN/CLEAR ISAC or NIS2 bundle."""
    inv = store.get_investigation(investigation_id)
    if not inv:
        raise ValueError(f"Investigation '{investigation_id}' not found.")

    prof = str(share_profile or "isac_share").strip().lower()
    if prof not in ("isac_share", "nis2_24h", "nis2_72h"):
        raise ValueError("share_profile must be one of: isac_share, nis2_24h, nis2_72h.")

    # Gather ALL registered Bell-LaPadula sensitive tokens (case + global RED/AMBER+STRICT) + caller extras
    sens_rows = store.list_sensitive_values(investigation_id=inv.id, include_global_red=True)
    tokens: list[str] = [r["normalized_value"] for r in sens_rows]
    for tok in extra_sensitive_tokens or []:
        if str(tok).strip():
            tokens.append(str(tok).strip())

    # Preserve shareable external public attacker indicators when downgrading AMBER -> GREEN/CLEAR
    # ONLY if they were NOT registered as higher-TLP victim tokens!
    redactor = BellLaPadulaRedactor(tokens, source_tlp=inv.tlp_level)
    fs = compile_factsheet_from_store(store, inv.id)
    wl = IOCDecayEngine().compile_watchlist(store, inv.id, active_only=True, min_score=60.0)
    now_iso = datetime.now(timezone.utc).isoformat()

    raw_snapshot = {
        "investigation_id": inv.id,
        "title": inv.title,
        "objective": inv.objective,
        "tlp": inv.tlp_level.value,
        "facts": [f.text for f in fs.facts],
        "indicators": [
            {"type": a.entity_type, "value": a.canonical_value, "decay_score": a.decay_score, "valid_until": a.valid_until}
            for a in wl.active_indicators
        ],
        "ttps": [p.canonical_value for p in wl.persistent_knowledge if p.entity_type == EntityType.ATTACK_PATTERN.value],
    }
    source_sha = canonical_json_sha256(raw_snapshot)

    san_title, c1 = redactor.redact_text(inv.title)
    san_obj, c2 = redactor.redact_text(inv.objective)
    san_facts: list[dict[str, str]] = []
    tot_redactions = c1 + c2
    for f in fs.facts:
        st, cf = redactor.redact_text(f.text)
        tot_redactions += cf
        san_facts.append({"id": f.id, "admiralty": f.admiralty_grade, "text": st})

    # Shareable indicators: only active non-hygiene-blocked, non-internal indicators that survive redaction intact
    san_iocs: list[dict[str, Any]] = []
    for a in wl.active_indicators:
        val_red, cv = redactor.redact_text(a.canonical_value)
        tot_redactions += cv
        if "[REDACTED" in val_red:
            continue  # Never emit redacted placeholders into shareable IOC feed
        san_iocs.append(
            {
                "entity_type": a.entity_type,
                "value": val_red,
                "decay_score": round(a.decay_score, 1),
                "valid_until": a.valid_until,
            }
        )

    ttps = sorted({p.canonical_value for p in wl.persistent_knowledge if p.entity_type == EntityType.ATTACK_PATTERN.value})

    # Build shareable payload (ISAC or EU NIS2 Article 23 24h/72h structured report)
    if prof == "nis2_24h":
        share_payload: dict[str, Any] = {
            "schema": "kermion.nis2_early_warning_24h.v1",
            "directive": "EU NIS2 Article 23(4)(a) — 24-Hour Early Warning",
            "tlp": target_tlp.value,
            "submitted_utc": now_iso,
            "incident_reference": inv.id[:12],
            "suspected_unlawful_or_malicious": True,
            "cross_border_impact_suspected": bool(san_iocs),
            "sanitized_summary": san_obj,
            "observed_attack_techniques": ttps,
            "shareable_external_iocs": san_iocs,
            "sanitized_facts": san_facts,
        }
    elif prof == "nis2_72h":
        ach_raw = (
            f"Leading={fs.ach_summary.get('leading_hypothesis')}, confidence_cap={fs.ach_summary.get('confidence_cap')}"
            if isinstance(fs.ach_summary, dict)
            else str(fs.ach_summary or "Under active investigation")
        )
        share_payload = {
            "schema": "kermion.nis2_incident_notification_72h.v1",
            "directive": "EU NIS2 Article 23(4)(b) — 72-Hour Incident Notification",
            "tlp": target_tlp.value,
            "submitted_utc": now_iso,
            "incident_reference": inv.id[:12],
            "initial_severity_and_impact": san_obj,
            "observed_attack_techniques": ttps,
            "indicators_of_compromise": san_iocs,
            "sanitized_facts": san_facts,
            "ach_assessment": redactor.redact_text(ach_raw)[0],
        }
    else:
        share_payload = {
            "schema": "kermion.isac_sanitized_share.v1",
            "tlp": target_tlp.value,
            "generated_utc": now_iso,
            "title": san_title,
            "summary": san_obj,
            "observed_attack_techniques": ttps,
            "active_iocs": san_iocs,
            "sanitized_facts": san_facts,
        }

    # Final recursive redaction sweep across entire payload
    share_payload, sweep_c = redactor.redact_obj(share_payload)
    tot_redactions += sweep_c

    brief_lines = [
        f"# Sanitized Sharing Brief (`TLP:{target_tlp.value}` · Profile: `{prof}`)",
        "",
        f"**Title:** {san_title}  ",
        f"**Downgraded From:** `TLP:{inv.tlp_level.value}` -> `TLP:{target_tlp.value}` · **Generated:** `{now_iso}`",
        "",
        "## Summary",
        san_obj,
        "",
        "## Shareable Active IOCs",
        *(f"- `{i['entity_type']}`: `{i['value']}` (decay={i['decay_score']}, valid_until={i['valid_until']})" for i in san_iocs),
        *(["- None (all sensitive internal tokens redacted)."] if not san_iocs else []),
        "",
        "## Observed ATT&CK Techniques",
        f"- {', '.join(f'`{t}`' for t in ttps) or 'None'}",
        "",
        "## Sanitized Facts",
        *(f"- **[{f['id']}]** ({f['admiralty']}): {f['text']}" for f in san_facts),
    ]
    san_brief_md, brief_c = redactor.redact_text("\n".join(brief_lines) + "\n")
    tot_redactions += brief_c

    # FAIL-CLOSED SELF-CHECK across both payload AND Markdown brief!
    ok_payload, leaks_p = redactor.verify_zero_residual_leaks(share_payload, target_tlp)
    ok_brief, leaks_b = redactor.verify_zero_residual_leaks(san_brief_md, target_tlp)
    if not (ok_payload and ok_brief):
        all_leaks = leaks_p + leaks_b
        raise RuntimeError(
            f"BELL-LAPADULA REDACTION SELF-CHECK FAILED ({len(all_leaks)} residual leak(s)): {'; '.join(all_leaks[:5])}"
        )

    sanitized_sha = canonical_json_sha256({"payload": share_payload, "brief": san_brief_md})
    cert: dict[str, Any] = {
        "certificate_schema": "kermion.redaction_certificate.v1",
        "investigation_id": inv.id,
        "original_tlp": inv.tlp_level.value,
        "target_tlp": target_tlp.value,
        "share_profile": prof,
        "issued_utc": now_iso,
        "source_snapshot_sha256": source_sha,
        "sanitized_bundle_sha256": sanitized_sha,
        "sensitive_tokens_enforced": len(redactor.sensitive_tokens),
        "redactions_applied": tot_redactions,
        "encodings_enforced": [
            "plaintext_ci",
            "defanged_brackets_parens",
            "url_encoded",
            "double_url_encoded",
            "base64_std_padded_unpadded",
            "base64_urlsafe_padded_unpadded",
            "hex_lower_upper",
            "zero_width_unicode_stripped",
        ],
        "residual_leak_check_passed": True,
        "residual_leaks_found": 0,
    }

    written_dir: str | None = None
    if out_dir is not None:
        out_root = Path(out_dir)
        out_root.mkdir(parents=True, exist_ok=True)
        (out_root / f"{prof}.json").write_text(json.dumps(share_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        (out_root / "sanitized_brief.md").write_text(san_brief_md, encoding="utf-8")
        (out_root / "redaction_certificate.json").write_text(json.dumps(cert, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        written_dir = str(out_root.resolve())

    store.append_audit(
        event_type="tlp_downgrade_bundle_exported",
        actor="redactor:bell_lapadula",
        payload={
            "original_tlp": inv.tlp_level.value,
            "target_tlp": target_tlp.value,
            "share_profile": prof,
            "redactions_applied": tot_redactions,
            "sanitized_bundle_sha256": sanitized_sha,
            "residual_leaks_found": 0,
        },
        investigation_id=inv.id,
    )
    return SanitizedShareBundleResult(
        investigation_id=inv.id,
        original_tlp=inv.tlp_level.value,
        target_tlp=target_tlp.value,
        share_profile=prof,
        redactions_applied=tot_redactions,
        sensitive_tokens_enforced=len(redactor.sensitive_tokens),
        residual_leak_check_passed=True,
        redaction_certificate=cert,
        sanitized_brief_md=san_brief_md,
        sanitized_payload=share_payload,
        written_dir=written_dir,
    )
