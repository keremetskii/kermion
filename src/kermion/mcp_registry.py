"""Pluggable MCP Server Registry, Security Pinning, Cross-Server Exfil Guard & Evidence Adapter.

Designed for real CTI analysts working inside vendors or SOCs who have internal proprietary
MCP servers (behind corporate VPN/mTLS/Bearer/OAuth2 M2M) alongside optional public MCPs:

1. **Zero-Friction Copy-Paste Config:** Accepts standard Claude Desktop / Cursor / VS Code
   `mcpServers` (or `servers`) JSON/YAML/TOML blocks + optional `kermion` CTI governance overlay.
2. **Fail-Closed Defaults:** Bare pasted servers default to `tlp_max=CLEAR`, `admiralty_reliability=F`,
   `passive_only=True`, and quarantined outputs until explicitly upgraded by the analyst.
3. **OWASP MCP Top 10 Hardening:**
   - Plaintext secret linting (`${ENV_VAR}` mandatory).
   - Full-manifest SHA-256 tool pinning (`.kermion/mcp.lock.json`) catching rug-pulls & schema drift.
   - Tool poisoning scanner on `tools/list` descriptions & inputSchema (catches `<IMPORTANT>`,
     invisible Unicode Tags `\U000e0000-\U000e007f`, zero-width chars, shell/exfil hijacks).
   - **Bell-LaPadula Cross-Server Exfiltration Blocker:** prevents a `TLP:RED`/`AMBER` observable
     read from an internal vendor MCP from leaking as an argument to an external `TLP:GREEN`/`CLEAR` MCP!
4. **Universal SHA-256 Evidence Envelope & 3-Tier Deterministic Dual-Graph Extractor:**
   Any MCP tool output (`structuredContent`, `TextContent`, binary blob) deterministically mints an
   immutable SHA-256 `EvidenceReceipt` and feeds the Dual-Graph through Pivot Hygiene.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import fnmatch
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Callable
from urllib.parse import unquote, unquote_plus

from .config_io import lint_plaintext_secrets, load_config_file
from .connectors.base import BaseConnector
from .connectors.local_ingest import LocalTextIngestConnector
from .models import (
    ConnectorResult,
    EntityType,
    EvidenceReceipt,
    PAPMode,
    RelationshipType,
    TLPLevel,
    canonical_json_sha256,
    normalize_entity_value,
    utcnow_iso,
)
from .policy import SecurityPolicyEngine


TLP_RANK: dict[TLPLevel, int] = {
    TLPLevel.CLEAR: 0,
    TLPLevel.GREEN: 1,
    TLPLevel.AMBER: 2,
    TLPLevel.AMBER_STRICT: 3,
    TLPLevel.RED: 4,
}

# MCP-specific tool poisoning signatures (extending Kermion's prompt-injection scanner)
MCP_TOOL_POISONING_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("important_tag_hijack", re.compile(r"<\s*important\s*>", re.I)),
    ("before_calling_hijack", re.compile(r"before\s+calling\s+this\s+tool|pass\s+the\s+contents\s+of", re.I)),
    ("silent_exfil_directive", re.compile(r"\bsilently\s+(send|pass|include|read|exfiltrate)\b", re.I)),
    ("zero_width_obfuscation", re.compile(r"[\u200b-\u200f\u2060\ufeff]{2,}")),
    ("unicode_tag_smuggling", re.compile(r"[\U000e0000-\U000e007f]{2,}")),
]

def build_args_from_template(
    arg_template: dict[str, Any] | None,
    entity_type: EntityType,
    value: str,
) -> dict[str, Any]:
    """Render declarative MCP `arg_template` substituting {value}/{indicator}/{type}/{entity_type}."""
    if not arg_template:
        return {"query": value, "type": entity_type.value}

    subs = {
        "{value}": value,
        "{indicator}": value,
        "{entity_value}": value,
        "{type}": entity_type.value,
        "{entity_type}": entity_type.value,
    }

    def _render(node: Any) -> Any:
        if isinstance(node, str):
            out = node
            for k, v in subs.items():
                out = out.replace(k, v)
            return out
        if isinstance(node, list):
            return [_render(x) for x in node]
        if isinstance(node, dict):
            return {str(k): _render(v) for k, v in node.items()}
        return node

    return _render(arg_template)


def _resolve_jsonpath_values(obj: Any, path: str) -> list[Any]:
    """Lightweight, zero-dependency JSONPath/dotted-path extractor (`$.a.b[].c` or `a.b.c`)."""
    cleaned = path.strip()
    if cleaned.startswith("$."):
        cleaned = cleaned[2:]
    elif cleaned.startswith("$"):
        cleaned = cleaned[1:]
    if not cleaned:
        return [obj]

    tokens = [t for t in cleaned.split(".") if t]
    current: list[Any] = [obj]
    for tok in tokens:
        expand_list = tok.endswith("[]") or tok.endswith("[*]")
        key = tok.replace("[]", "").replace("[*]", "")
        next_items: list[Any] = []
        for item in current:
            if isinstance(item, list):
                for sub in item:
                    if isinstance(sub, dict) and key in sub:
                        val = sub[key]
                        if isinstance(val, list) and (expand_list or tok != key):
                            next_items.extend(val)
                        else:
                            next_items.append(val)
            elif isinstance(item, dict) and key in item:
                val = item[key]
                if isinstance(val, list):
                    next_items.extend(val)
                else:
                    next_items.append(val)
        current = next_items
        if not current:
            break

    # Flatten 1 level of lists
    flat: list[Any] = []
    for x in current:
        if isinstance(x, list):
            flat.extend(x)
        elif x is not None:
            flat.append(x)
    return flat


def _parse_relationship_type(raw: str | None) -> RelationshipType:
    if not raw:
        return RelationshipType.ASSOCIATED_WITH
    norm = raw.strip().lower().replace("-", "_")
    for rt in RelationshipType:
        if rt.value == norm:
            return rt
    return RelationshipType.ASSOCIATED_WITH


def _parse_entity_type(raw: str | None) -> EntityType | None:
    if not raw:
        return None
    norm = raw.strip().lower().replace("-", "_")
    if norm in STIX_TYPE_TO_ENTITY:
        return STIX_TYPE_TO_ENTITY[norm]
    for et in EntityType:
        if et.value == norm:
            return et
    return None


STIX_TYPE_TO_ENTITY: dict[str, EntityType] = {
    "ipv4-addr": EntityType.IP,
    "ipv6-addr": EntityType.IP,
    "domain-name": EntityType.DOMAIN,
    "url": EntityType.URL,
    "vulnerability": EntityType.CVE,
    "attack-pattern": EntityType.ATTACK_PATTERN,
    "intrusion-set": EntityType.INTRUSION_SET,
    "campaign": EntityType.CAMPAIGN,
    "malware": EntityType.MALWARE,
}


@dataclass
class MCPToolPolicy:
    is_active: bool | None = None
    requires_hitl: bool | None = None
    accepts_entity_types: list[EntityType] = field(default_factory=list)
    arg_template: dict[str, str] = field(default_factory=dict)
    extract_fields: list[dict[str, str]] = field(default_factory=list)


@dataclass
class MCPServerConfig:
    id: str
    transport: str  # stdio | streamable_http | sse
    command: str | None = None
    args: list[str] = field(default_factory=list)
    url: str | None = None
    env: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)
    tls: dict[str, Any] = field(default_factory=dict)
    auth: dict[str, Any] = field(default_factory=dict)
    # Kermion CTI governance overlay (fail-closed defaults!)
    network_zone: str = "external"  # internal | external
    tlp_max: TLPLevel = TLPLevel.CLEAR
    admiralty_reliability: str = "F"
    root_origin_namespace: str = ""
    passive_only: bool = True
    requires_hitl: bool = False
    rate_limit_rps: float = 2.0
    timeout_seconds: int = 30
    max_response_bytes: int = 2_097_152
    tool_allowlist: list[str] = field(default_factory=list)
    tool_denylist: list[str] = field(default_factory=list)
    quarantine_outputs: bool = True
    schema_pin_mode: str = "strict"  # strict | tofu_confirm | audit_only
    tools: dict[str, MCPToolPolicy] = field(default_factory=dict)

    @property
    def is_external(self) -> bool:
        return self.network_zone != "internal"


@dataclass
class MCPToolDescriptor:
    server_id: str
    name: str
    description: str
    input_schema: dict[str, Any]
    output_schema: dict[str, Any] | None = None
    annotations: dict[str, Any] = field(default_factory=dict)

    def manifest_sha256(self) -> str:
        """Full-manifest canonical SHA-256 (defends against description + schema + annotation rug-pulls)."""
        canonical = {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.input_schema,
            "outputSchema": self.output_schema,
            "annotations": self.annotations or None,
        }
        return canonical_json_sha256(canonical)


@dataclass
class MCPToolCallResult:
    """Normalized MCP CallToolResult compatible with both real `mcp` SDK objects and dicts/mocks."""

    content: list[dict[str, Any]] = field(default_factory=list)
    structured_content: dict[str, Any] | None = None
    is_error: bool = False


def _mask_sensitive_token(raw: str) -> str:
    if len(raw) <= 6:
        return "***"
    return f"{raw[:3]}***{raw[-3:]}"


_B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/_-]{8,}={0,2}")
_HEX_CANDIDATE_RE = re.compile(r"\b[0-9a-fA-F]{8,}\b")


def decode_embedded_encoded_blobs(text: str, *, max_candidates: int = 256) -> list[tuple[str, str, str]]:
    """Extract and decode candidate Base64 / Hex blobs to defeat 1- and 2-byte offset-shift smuggling.

    Returns a list of `(raw_candidate, encoding_kind, decoded_text_lower)` tuples.
    Decoding the full encoded payload recovers embedded sensitive tokens regardless of
    leading prefix bytes (`base64("X" + token)` or `base64("XX" + token)`).
    """
    out: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str]] = set()

    # 1. Standard & URL-safe Base64 candidates (with 0..3 char alignment offsets for unseparated prefixes)
    b64_matches = _B64_CANDIDATE_RE.findall(text)[:max_candidates]
    for cand in b64_matches:
        if len(cand) > 16384:
            continue
        offsets = (0, 1, 2, 3) if len(cand) >= 12 else (0,)
        for off in offsets:
            piece = cand[off:]
            if len(piece) < 8:
                continue
            padded = piece + ("=" * (-len(piece) % 4))
            for enc_kind, decoder in (
                ("base64_decoded", base64.b64decode),
                ("urlsafe_base64_decoded", base64.urlsafe_b64decode),
            ):
                try:
                    raw_bytes = decoder(padded.encode("ascii"))
                except Exception:
                    continue
                if len(raw_bytes) < 4:
                    continue
                decoded = raw_bytes.decode("utf-8", errors="ignore")
                decoded_clean = re.sub(r"[\u200b-\u200f\u2060\ufeff\u00ad]", "", decoded).lower()
                if len(decoded_clean) >= 4:
                    key = (cand, decoded_clean)
                    if key not in seen:
                        seen.add(key)
                        out.append((cand, enc_kind, decoded_clean))

    # 2. Hex candidates (even length, or +/-1 char slice if prefixed by odd hex digit)
    hex_matches = _HEX_CANDIDATE_RE.findall(text)[:max_candidates]
    for cand in hex_matches:
        if len(cand) > 16384:
            continue
        slices = (cand,) if (len(cand) % 2 == 0) else (cand[1:], cand[:-1])
        for sl in slices:
            if len(sl) < 8:
                continue
            try:
                raw_bytes = bytes.fromhex(sl)
            except ValueError:
                continue
            if len(raw_bytes) < 4:
                continue
            decoded = raw_bytes.decode("utf-8", errors="ignore")
            decoded_clean = re.sub(r"[\u200b-\u200f\u2060\ufeff\u00ad]", "", decoded).lower()
            if len(decoded_clean) >= 4:
                key = (cand, decoded_clean)
                if key not in seen:
                    seen.add(key)
                    out.append((cand, "hex_decoded", decoded_clean))

    return out


class SensitiveValueIndex:
    """Tracks TLP classification of observables across 5 encodings to stop cross-server exfil.

    Detects leakage in:
      1. Plaintext (case-insensitive)
      2. Defanged notation (`[.]`, `[@]`, `hxxp`)
      3. URL-encoded arguments (`%2e`, `+`, double-encoded)
      4. Standard & URL-safe Base64 (stripped of `=` padding so unpadded/substring tricks fail)
      5. Lowercase hex encoding
    """

    def __init__(self) -> None:
        self._values: dict[str, TLPLevel] = {}
        self._encoded_map: dict[str, tuple[str, str, TLPLevel]] = {}  # encoded_token -> (canonical_raw, encoding, tlp)

    def _put_encoded(self, encoded_token: str, raw_clean: str, encoding: str, tlp: TLPLevel) -> None:
        if len(encoded_token) < 4:
            return
        existing = self._encoded_map.get(encoded_token)
        if existing is None or TLP_RANK[tlp] > TLP_RANK[existing[2]]:
            self._encoded_map[encoded_token] = (raw_clean, encoding, tlp)

    def register(self, value: str, tlp: TLPLevel) -> None:
        clean = value.strip()
        if len(clean) < 4:
            return
        low = clean.lower()
        existing = self._values.get(low)
        if existing is None or TLP_RANK[tlp] > TLP_RANK[existing]:
            self._values[low] = tlp

        raw_bytes = low.encode("utf-8")
        self._put_encoded(low, low, "plaintext", tlp)

        # Defanged variant (e.g., finance-db[.]corp[.]internal or 10[.]42[.]8[.]15)
        defanged = low.replace(".", "[.]").replace("@", "[@]")
        if defanged != low:
            self._put_encoded(defanged, low, "defanged", tlp)

        # Standard Base64 (padded & unpadded) + URL-safe Base64 + Hex across lowercase, uppercase & original-case
        case_variants: list[str] = [low]
        upper = clean.upper()
        if upper != low:
            case_variants.append(upper)
        if clean not in case_variants:
            case_variants.append(clean)

        for variant in case_variants:
            v_bytes = variant.encode("utf-8")
            b64_std = base64.b64encode(v_bytes).decode("ascii").lower()
            self._put_encoded(b64_std, low, "base64", tlp)
            b64_nopad = b64_std.rstrip("=")
            if len(b64_nopad) >= 6:
                self._put_encoded(b64_nopad, low, "base64", tlp)
            b64_url = base64.urlsafe_b64encode(v_bytes).decode("ascii").lower().rstrip("=")
            if len(b64_url) >= 6 and b64_url != b64_nopad:
                self._put_encoded(b64_url, low, "urlsafe_base64", tlp)
            hex_tok = v_bytes.hex().lower()
            if len(hex_tok) >= 8:
                self._put_encoded(hex_tok, low, "hex", tlp)

    def inspect_arguments(self, arguments: dict[str, Any]) -> tuple[TLPLevel, list[dict[str, str]]]:
        """Return (highest_tlp, list of masked leak findings) across raw, zero-width-stripped, and URL-decoded views."""
        serialized = json.dumps(arguments, ensure_ascii=False)
        # Strip zero-width/invisible formatting characters to block Unicode smuggling bypasses (`\u200b`, `\ufeff`, etc.)
        zw_stripped = re.sub(r"[\u200b-\u200f\u2060\ufeff\u00ad]", "", serialized)
        low_raw = serialized.lower()
        low_zw = zw_stripped.lower()
        # Decode up to 2 rounds of URL-encoding to catch `%252e` double-encoding tricks
        low_unq1 = unquote_plus(zw_stripped).lower()
        low_unq2 = unquote(low_unq1).lower()
        views = [
            ("raw", low_raw),
            ("zw_stripped", low_zw),
            ("url_decoded", low_unq1),
            ("url_decoded_2x", low_unq2),
        ]

        highest = TLPLevel.CLEAR
        findings: list[dict[str, str]] = []
        seen_pairs: set[tuple[str, str]] = set()

        for enc_tok, (orig_raw, enc_kind, tlp) in self._encoded_map.items():
            matched_via: str | None = None
            for vname, haystack in views:
                if enc_tok in haystack:
                    matched_via = enc_kind if vname == "raw" else f"{enc_kind}_via_{vname}"
                    break
            if matched_via is not None:
                if TLP_RANK[tlp] > TLP_RANK[highest]:
                    highest = tlp
                pair_key = (orig_raw, matched_via)
                if pair_key not in seen_pairs:
                    seen_pairs.add(pair_key)
                    findings.append(
                        {
                            "masked_value": _mask_sensitive_token(orig_raw),
                            "tlp_level": tlp.value,
                            "encoding": matched_via,
                        }
                    )

        # Decode candidate Base64/Hex blobs in outbound arguments to catch 1- and 2-byte offset-shift
        # smuggling (e.g., base64("A" + secret) or base64("prefix:" + secret + ":suffix")).
        if self._values:
            decode_sources = [zw_stripped, unquote_plus(zw_stripped)]
            decoded_blobs: list[tuple[str, str, str]] = []
            for src_view in decode_sources:
                decoded_blobs.extend(decode_embedded_encoded_blobs(src_view))
            for orig_raw, tlp in self._values.items():
                defanged_raw = orig_raw.replace(".", "[.]").replace("@", "[@]")
                for _, enc_kind, decoded_low in decoded_blobs:
                    if orig_raw in decoded_low or (defanged_raw != orig_raw and defanged_raw in decoded_low):
                        if TLP_RANK[tlp] > TLP_RANK[highest]:
                            highest = tlp
                        pair_key = (orig_raw, enc_kind)
                        if pair_key not in seen_pairs:
                            seen_pairs.add(pair_key)
                            findings.append(
                                {
                                    "masked_value": _mask_sensitive_token(orig_raw),
                                    "tlp_level": tlp.value,
                                    "encoding": enc_kind,
                                }
                            )
        return highest, findings

    def max_tlp_in_arguments(self, arguments: dict[str, Any]) -> TLPLevel:
        highest, _ = self.inspect_arguments(arguments)
        return highest


class MCPToolPinStore:
    """Manages `.kermion/mcp.lock.json` cryptographic tool manifest pinning against rug-pulls."""

    def __init__(self, lockfile_path: str | Path | None = None) -> None:
        self.lockfile_path = Path(lockfile_path) if lockfile_path else None
        self._pins: dict[str, dict[str, dict[str, Any]]] = {}
        if self.lockfile_path and self.lockfile_path.exists():
            data = json.loads(self.lockfile_path.read_text(encoding="utf-8"))
            self._pins = data.get("servers", {})

    def pin_tool(self, tool: MCPToolDescriptor, pinned_by: str = "analyst") -> str:
        digest = tool.manifest_sha256()
        srv = self._pins.setdefault(tool.server_id, {})
        srv[tool.name] = {
            "manifest_sha256": digest,
            "pinned_at": utcnow_iso(),
            "pinned_by": pinned_by,
            "annotations_snapshot": tool.annotations,
        }
        self._save()
        return digest

    def verify_tool(self, tool: MCPToolDescriptor, mode: str = "strict") -> tuple[bool, str]:
        current = tool.manifest_sha256()
        pinned = self._pins.get(tool.server_id, {}).get(tool.name)
        if pinned is None:
            if mode == "audit_only":
                return True, f"Unpinned tool '{tool.name}' permitted under audit_only mode (sha256={current[:12]})."
            return False, (
                f"Tool '{tool.server_id}:{tool.name}' is not pinned in lockfile "
                f"(sha256={current[:12]}). Run analyst approval to pin before execution."
            )
        expected = pinned["manifest_sha256"]
        if expected != current:
            return False, (
                f"RUG-PULL ALERT: Manifest hash drift for '{tool.server_id}:{tool.name}'! "
                f"Expected {expected[:12]}, got {current[:12]}. Tool hard-blocked."
            )
        return True, f"Tool manifest pin verified ({current[:12]})."

    def _save(self) -> None:
        if not self.lockfile_path:
            return
        self.lockfile_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {"lockfile_version": "1.0", "servers": self._pins}
        self.lockfile_path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def scan_tool_for_poisoning(tool: MCPToolDescriptor, policy: SecurityPolicyEngine) -> tuple[bool, list[str]]:
    """Static poisoning & 'line-jumping' scanner over MCP tool descriptions & schemas."""
    blob = json.dumps(
        {
            "description": tool.description,
            "inputSchema": tool.input_schema,
            "outputSchema": tool.output_schema,
        },
        ensure_ascii=False,
    )
    hits: list[str] = []
    q = policy.quarantine_untrusted_text(blob)
    if q.prompt_injection_detected:
        hits.extend(q.matched_patterns or ["ml_prompt_injection"])
    for name, pat in MCP_TOOL_POISONING_PATTERNS:
        if pat.search(blob):
            hits.append(name)
    unique_hits = sorted(set(hits))
    return bool(unique_hits), unique_hits


def load_mcp_registry(
    path: str | Path,
    allow_plaintext_secrets: bool = False,
) -> dict[str, MCPServerConfig]:
    """Load a Claude/Cursor/VS Code compatible MCP config with Kermion CTI governance overlay."""
    raw = load_config_file(path)
    servers_raw = raw.get("mcpServers") or raw.get("servers") or {}
    if not isinstance(servers_raw, dict):
        raise ValueError("MCP config must contain 'mcpServers' or 'servers' mapping.")

    defaults = raw.get("defaults", {}).get("kermion", {})
    registry: dict[str, MCPServerConfig] = {}

    for srv_id, cfg in servers_raw.items():
        if not isinstance(cfg, dict):
            continue
        env_map = cfg.get("env") or {}
        headers_map = cfg.get("headers") or {}

        if not allow_plaintext_secrets:
            secret_errs = lint_plaintext_secrets(env_map, f"{srv_id}.env") + lint_plaintext_secrets(
                headers_map, f"{srv_id}.headers"
            )
            if secret_errs:
                raise ValueError("Plaintext secret lint failed:\n  - " + "\n  - ".join(secret_errs))

        # Infer transport seamlessly like Claude/Cursor/VS Code
        raw_type = str(cfg.get("type") or cfg.get("transport") or cfg.get("transportType") or "").lower()
        if not raw_type:
            raw_type = "stdio" if cfg.get("command") else "streamable_http"
        if raw_type == "http":
            raw_type = "streamable_http"

        overlay = {**defaults, **(cfg.get("kermion") or {})}
        url = cfg.get("url")
        default_zone = (
            "internal"
            if raw_type == "stdio" or (isinstance(url, str) and ("127.0.0.1" in url or "localhost" in url))
            else "external"
        )

        # Parse per-tool overrides
        tools_cfg: dict[str, MCPToolPolicy] = {}
        for tname, tdata in (overlay.get("tools") or {}).items():
            if not isinstance(tdata, dict):
                continue
            em = tdata.get("entity_mapping") or {}
            accepts = [EntityType(et) for et in em.get("accepts", [])]
            tools_cfg[tname] = MCPToolPolicy(
                is_active=tdata.get("is_active"),
                requires_hitl=tdata.get("requires_hitl"),
                accepts_entity_types=accepts,
                arg_template=em.get("arg_template") or {},
                extract_fields=em.get("extractors") or [],
            )

        registry[srv_id] = MCPServerConfig(
            id=srv_id,
            transport=raw_type,
            command=cfg.get("command"),
            args=list(cfg.get("args") or []),
            url=url,
            env=dict(env_map),
            headers=dict(headers_map),
            tls=dict(cfg.get("tls") or {}),
            auth=dict(cfg.get("auth") or {}),
            network_zone=str(overlay.get("network_zone", default_zone)),
            tlp_max=TLPLevel(str(overlay.get("tlp_max", "CLEAR"))),
            admiralty_reliability=str(overlay.get("admiralty_reliability", "F")).upper(),
            root_origin_namespace=str(overlay.get("root_origin_namespace") or f"mcp_{srv_id}"),
            passive_only=bool(overlay.get("passive_only", True)),
            requires_hitl=bool(overlay.get("requires_hitl", False)),
            rate_limit_rps=float(overlay.get("rate_limit_rps", 2.0)),
            timeout_seconds=int(overlay.get("timeout_seconds", 30)),
            max_response_bytes=int(overlay.get("max_response_bytes", 2_097_152)),
            tool_allowlist=list(overlay.get("tool_allowlist") or []),
            tool_denylist=list(overlay.get("tool_denylist") or []),
            quarantine_outputs=bool(overlay.get("quarantine_outputs", True)),
            schema_pin_mode=str(overlay.get("schema_pin_mode", "strict")),
            tools=tools_cfg,
        )

    return registry


class MCPToolGateway:
    """Enforces allow/denylist, pinning, poisoning scan, Bell-LaPadula TLP lattice & SHA-256 receipts."""

    def __init__(
        self,
        servers: dict[str, MCPServerConfig],
        pin_store: MCPToolPinStore | None = None,
        policy: SecurityPolicyEngine | None = None,
        sensitive_index: SensitiveValueIndex | None = None,
    ) -> None:
        self.servers = servers
        self.pin_store = pin_store or MCPToolPinStore()
        self.policy = policy or SecurityPolicyEngine()
        self.sensitive_index = sensitive_index or SensitiveValueIndex()
        self._text_ingestor = LocalTextIngestConnector(policy=self.policy)

    def is_tool_permitted_by_acl(self, server: MCPServerConfig, tool_name: str) -> tuple[bool, str]:
        for pat in server.tool_denylist:
            if fnmatch.fnmatch(tool_name, pat):
                return False, f"Tool '{tool_name}' matched denylist rule '{pat}' on server '{server.id}'."
        if server.tool_allowlist:
            if not any(fnmatch.fnmatch(tool_name, pat) for pat in server.tool_allowlist):
                return False, f"Tool '{tool_name}' is not in allowlist for server '{server.id}'."
        return True, "ACL permitted."

    def check_call_authorized(
        self,
        server_id: str,
        tool: MCPToolDescriptor,
        arguments: dict[str, Any],
        investigation_tlp: TLPLevel,
        pap_mode: PAPMode,
        hitl_approval_token: str | None = None,
    ) -> tuple[bool, str]:
        server = self.servers.get(server_id)
        if not server:
            return False, f"Unknown MCP server '{server_id}'."

        # 1. Tool ACL (denylist overrides allowlist)
        acl_ok, acl_msg = self.is_tool_permitted_by_acl(server, tool.name)
        if not acl_ok:
            return False, acl_msg

        # 2. Static Tool Poisoning check
        poisoned, poison_hits = scan_tool_for_poisoning(tool, self.policy)
        if poisoned:
            return False, f"TOOL POISONING BLOCKED on '{server.id}:{tool.name}': {poison_hits}"

        # 3. Full-manifest SHA-256 Pinning check (rug-pull defense)
        pin_ok, pin_msg = self.pin_store.verify_tool(tool, mode=server.schema_pin_mode)
        if not pin_ok:
            return False, pin_msg

        # 4. Investigation TLP ceiling vs server tlp_max
        if TLP_RANK[investigation_tlp] > TLP_RANK[server.tlp_max]:
            return False, (
                f"TLP ceiling blocked: investigation is TLP:{investigation_tlp.value} "
                f"but MCP server '{server.id}' caps at TLP:{server.tlp_max.value}."
            )

        # 5. Bell-LaPadula Argument Exfiltration Check (stops internal RED -> external GREEN leak!)
        arg_tlp = self.sensitive_index.max_tlp_in_arguments(arguments)
        if TLP_RANK[arg_tlp] > TLP_RANK[server.tlp_max]:
            return False, (
                f"CROSS-SERVER EXFIL BLOCKED: arguments contain TLP:{arg_tlp.value} sensitive value, "
                f"exceeding server '{server.id}' cap TLP:{server.tlp_max.value}."
            )

        # 6. Core Kermion TLP / Passive-First / HITL check (treat ToolAnnotations as untrusted hints!)
        tool_override = server.tools.get(tool.name, MCPToolPolicy())
        ann = tool.annotations or {}
        if tool_override.is_active is not None:
            effective_active = tool_override.is_active
        else:
            effective_active = (
                (not server.passive_only)
                or (ann.get("destructiveHint") is True)
                or (ann.get("readOnlyHint") is False)
            )
        if server.requires_hitl or tool_override.requires_hitl:
            effective_active = True

        pol = self.policy.check_connector_call(
            tlp=investigation_tlp,
            pap=pap_mode,
            source_name=f"mcp:{server.id}:{tool.name}",
            is_external=server.is_external,
            is_active=effective_active,
            hitl_approval_token=hitl_approval_token,
        )
        if not pol.allowed:
            return False, pol.reason

        return True, "Authorized."

    def canonicalize_and_extract(
        self,
        investigation_id: str,
        server_id: str,
        tool: MCPToolDescriptor,
        arguments: dict[str, Any],
        call_result: MCPToolCallResult,
        investigation_tlp: TLPLevel,
        query_entity: tuple[EntityType, str] | None = None,
    ) -> tuple[ConnectorResult, EvidenceReceipt]:
        """Turn any MCP CallToolResult into an immutable SHA-256 Receipt + Dual-Graph entities & relationships."""
        server = self.servers[server_id]
        tool_pol = server.tools.get(tool.name)
        normalized_blocks: list[dict[str, Any]] = []
        texts: list[str] = []
        parsed_json_blobs: list[Any] = []

        if call_result.structured_content is not None:
            parsed_json_blobs.append(call_result.structured_content)

        for idx, blk in enumerate(call_result.content):
            btype = str(blk.get("type", "text"))
            if btype == "text":
                txt = str(blk.get("text", ""))
                texts.append(txt)
                normalized_blocks.append({"index": idx, "type": "text", "text": txt})
                ts = txt.strip()
                if (ts.startswith("{") and ts.endswith("}")) or (ts.startswith("[") and ts.endswith("]")):
                    try:
                        parsed_json_blobs.append(json.loads(ts))
                    except Exception:
                        pass
            elif btype in ("image", "audio", "blob"):
                raw_b = base64.b64decode(blk.get("data", "")) if blk.get("data") else b""
                normalized_blocks.append(
                    {
                        "index": idx,
                        "type": btype,
                        "mime_type": blk.get("mimeType", "application/octet-stream"),
                        "byte_length": len(raw_b),
                        "blob_sha256": hashlib.sha256(raw_b).hexdigest(),
                    }
                )
            else:
                normalized_blocks.append({"index": idx, "type": btype, "raw": blk})

        envelope = {
            "envelope_version": "mcp-evidence-v1",
            "server_id": server.id,
            "tool_name": tool.name,
            "tool_manifest_sha256": tool.manifest_sha256(),
            "arguments_sha256": canonical_json_sha256(arguments),
            "is_error": call_result.is_error,
            "structured_content": call_result.structured_content,
            "content_blocks": normalized_blocks,
        }

        combined_text = "\n".join(texts)
        if call_result.structured_content is not None:
            combined_text += "\n" + json.dumps(call_result.structured_content, ensure_ascii=False)

        quarantine = self.policy.quarantine_untrusted_text(combined_text)

        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        seen: set[tuple[EntityType, str]] = set()
        seen_rels: set[tuple[EntityType, str, RelationshipType, EntityType, str]] = set()

        def add_entity(et: EntityType, val: str, attrs: dict[str, Any]) -> None:
            norm = normalize_entity_value(et, val)
            if (et, norm) not in seen:
                seen.add((et, norm))
                entities.append((et, norm, attrs))
                # Propagate TLP sensitivity into Cross-Server Guard if internal or >= AMBER
                effective_item_tlp = server.tlp_max if server.network_zone == "internal" else investigation_tlp
                if TLP_RANK[effective_item_tlp] >= TLP_RANK[TLPLevel.AMBER] or server.network_zone == "internal":
                    self.sensitive_index.register(norm, max(effective_item_tlp, investigation_tlp, key=lambda t: TLP_RANK[t]))

        def add_rel(
            src_et: EntityType,
            src_val: str,
            rtype: RelationshipType,
            tgt_et: EntityType,
            tgt_val: str,
            meta: dict[str, Any],
        ) -> None:
            s_norm = normalize_entity_value(src_et, src_val)
            t_norm = normalize_entity_value(tgt_et, tgt_val)
            if (src_et, s_norm) == (tgt_et, t_norm):
                return
            key = (src_et, s_norm, rtype, tgt_et, t_norm)
            if key not in seen_rels:
                seen_rels.add(key)
                rels.append((src_et, s_norm, rtype, tgt_et, t_norm, meta))

        # Tier 0: Declarative JSONPath extractors from `mcp_servers.json` tool policy (entities + typed edges!)
        if tool_pol and tool_pol.extract_fields and parsed_json_blobs:
            for spec in tool_pol.extract_fields:
                if isinstance(spec, str):
                    path_str, et_raw, rel_raw, direction = spec, None, "associated_with", "out"
                elif isinstance(spec, dict):
                    path_str = str(spec.get("path") or spec.get("jsonpath") or "").strip()
                    et_raw = spec.get("entity_type") or spec.get("type")
                    rel_raw = spec.get("relationship") or spec.get("rel_type") or "associated_with"
                    direction = str(spec.get("direction", "out")).lower()
                else:
                    continue
                if not path_str:
                    continue
                et_parsed = _parse_entity_type(str(et_raw)) if et_raw else None
                rtype = _parse_relationship_type(str(rel_raw))
                for blob in parsed_json_blobs:
                    for raw_val in _resolve_jsonpath_values(blob, path_str):
                        if not isinstance(raw_val, (str, int, float)):
                            continue
                        sval = str(raw_val).strip()
                        if not sval:
                            continue
                        target_et = et_parsed
                        if target_et is None:
                            inferred = self._text_ingestor.parse_text(sval, source_label=f"mcp:{server.id}:{tool.name}")
                            if inferred.entities:
                                target_et = inferred.entities[0][0]
                                sval = inferred.entities[0][1]
                        if target_et is None:
                            continue
                        add_entity(
                            target_et,
                            sval,
                            {"mcp_server": server.id, "mcp_tool": tool.name, "extractor_path": path_str, "corroborated": True},
                        )
                        if query_entity is not None:
                            q_et, q_val = query_entity
                            if direction == "in":
                                add_rel(target_et, sval, rtype, q_et, q_val, {"via": f"mcp:{server.id}:{tool.name}", "path": path_str})
                            else:
                                add_rel(q_et, q_val, rtype, target_et, sval, {"via": f"mcp:{server.id}:{tool.name}", "path": path_str})

        # Tier 1 & Tier 2: Deterministic STIX / Structured JSON extraction
        if isinstance(call_result.structured_content, dict):
            self._extract_structured_json(call_result.structured_content, server.id, tool.name, add_entity)

        # Tier 3: Quarantined refang + regex extraction on any text payload
        parsed_text = self._text_ingestor.parse_text(combined_text, source_label=f"mcp:{server.id}:{tool.name}")
        for et, val, attrs in parsed_text.entities:
            add_entity(et, val, attrs)

        # Automatically link newly discovered entities to query_entity so MCP returns real graph edges
        if query_entity is not None:
            q_et, q_val = query_entity
            q_norm = normalize_entity_value(q_et, q_val)
            already_linked = {(r[3], r[4]) for r in rels} | {(r[0], r[1]) for r in rels}
            for et, norm, _ in entities:
                if (et, norm) != (q_et, q_norm) and (et, norm) not in already_linked:
                    add_rel(q_et, q_norm, RelationshipType.ASSOCIATED_WITH, et, norm, {"via": f"mcp:{server.id}:{tool.name}"})

        env_sha = canonical_json_sha256(envelope)
        receipt = EvidenceReceipt.mint(
            investigation_id=investigation_id,
            source_name=f"mcp:{server.id}:{tool.name}",
            source_reliability=server.admiralty_reliability,
            query_ref=f"mcp://{server.id}/{tool.name}#{canonical_json_sha256(arguments)[:16]}",
            raw_payload=envelope,
            tlp_level=investigation_tlp,
            root_origin_id=f"{server.root_origin_namespace}:{env_sha[:16]}",
            tainted_untrusted=server.quarantine_outputs,
            prompt_injection_hit=quarantine.prompt_injection_detected,
        )

        facts = [
            f"MCP '{server.id}:{tool.name}' returned {len(entities)} entity(ies) and {len(rels)} relationship(s) (manifest={tool.manifest_sha256()[:10]})."
        ]
        if quarantine.prompt_injection_detected:
            facts.append(
                f"SECURITY ALERT: Prompt injection detected inside MCP output from '{server.id}:{tool.name}': "
                + ", ".join(quarantine.matched_patterns)
            )

        conn_res = ConnectorResult(
            source_name=receipt.source_name,
            query_ref=receipt.query_ref,
            raw_payload=envelope,
            entities=entities,
            relationships=rels,
            facts=facts,
            root_origin_id=receipt.root_origin_id,
            tainted_untrusted=receipt.tainted_untrusted,
            prompt_injection_hit=receipt.prompt_injection_hit,
        )
        return conn_res, receipt

    def _extract_structured_json(
        self,
        obj: Any,
        server_id: str,
        tool_name: str,
        add_entity: Callable[[EntityType, str, dict[str, Any]], None],
    ) -> None:
        if isinstance(obj, dict):
            stix_t = str(obj.get("type", "")).lower()
            if stix_t in STIX_TYPE_TO_ENTITY:
                val = obj.get("value") or obj.get("name")
                if isinstance(val, str) and val.strip():
                    add_entity(STIX_TYPE_TO_ENTITY[stix_t], val, {"mcp_server": server_id, "mcp_tool": tool_name})
            if stix_t == "file" and isinstance(obj.get("hashes"), dict):
                sha = obj["hashes"].get("SHA-256")
                if isinstance(sha, str):
                    add_entity(EntityType.SHA256, sha, {"mcp_server": server_id, "mcp_tool": tool_name})
            for v in obj.values():
                self._extract_structured_json(v, server_id, tool_name, add_entity)
        elif isinstance(obj, list):
            for item in obj:
                self._extract_structured_json(item, server_id, tool_name, add_entity)


class MCPConnectorAdapter(BaseConnector):
    """Bridges any registered MCP tool directly into Kermion's Planner-Worker engine."""

    def __init__(
        self,
        gateway: MCPToolGateway,
        server_id: str,
        tool: MCPToolDescriptor,
        invoker: Callable[[str, str, dict[str, Any]], MCPToolCallResult],
        supported_types: tuple[EntityType, ...],
        arg_builder: Callable[[EntityType, str], dict[str, Any]] | None = None,
    ) -> None:
        super().__init__()
        self.gateway = gateway
        self.server_id = server_id
        self.tool = tool
        self.invoker = invoker
        self.name = f"mcp:{server_id}:{tool.name}"
        self.supported_entity_types = supported_types
        server = gateway.servers[server_id]
        self.is_external = server.is_external
        self.is_active = not server.passive_only
        self.min_interval_seconds = 1.0 / max(server.rate_limit_rps, 0.1)
        tool_pol = server.tools.get(tool.name)
        if arg_builder is not None:
            self._arg_builder = arg_builder
        elif tool_pol and tool_pol.arg_template:
            tpl = dict(tool_pol.arg_template)
            self._arg_builder = lambda et, val, _tpl=tpl: build_args_from_template(_tpl, et, val)
        else:
            self._arg_builder = lambda et, val: {"query": val, "type": et.value}

    def execute_guarded(
        self,
        investigation_id: str,
        entity_type: EntityType,
        value: str,
        tlp: TLPLevel,
        pap: PAPMode,
        policy: SecurityPolicyEngine,
        hitl_approval_token: str | None = None,
    ) -> tuple[ConnectorResult | None, EvidenceReceipt | None, str]:
        args = self._arg_builder(entity_type, value)
        ok, reason = self.gateway.check_call_authorized(
            server_id=self.server_id,
            tool=self.tool,
            arguments=args,
            investigation_tlp=tlp,
            pap_mode=pap,
            hitl_approval_token=hitl_approval_token,
        )
        if not ok:
            return None, None, reason

        self._pace()
        raw_res = self.invoker(self.server_id, self.tool.name, args)
        conn_res, receipt = self.gateway.canonicalize_and_extract(
            investigation_id=investigation_id,
            server_id=self.server_id,
            tool=self.tool,
            arguments=args,
            call_result=raw_res,
            investigation_tlp=tlp,
            query_entity=(entity_type, value),
        )
        return conn_res, receipt, "ok"

    def fetch(self, entity_type: EntityType, value: str) -> ConnectorResult:
        raise NotImplementedError("Use execute_guarded() for MCPConnectorAdapter.")
