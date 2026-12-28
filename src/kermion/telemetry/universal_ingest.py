"""Universal Multi-Format Telemetry Ingestion & Out-of-Core DuckDB Triage Engine (CF-096, CF-097).

Gives CTI analysts & host frontier agents a single deterministic, receipt-backed ingestion layer
for heterogeneous real-world security telemetry:

Layer 1 — Out-of-Core DuckDB SQL Triage (`inspect_dump`, `query_dump`):
  Handles arbitrarily large `.jsonl`, `.ndjson`, `.json`, `.csv`, `.tsv`, `.parquet`, `.sqlite`/`.db`,
  and `.gz` dumps (Splunk/Sentinel/BigQuery/SQL exports) without blowing RAM or LLM context,
  enforcing a strict read-only SQL firewall (zero COPY/ATTACH/LOAD/DDL/DML/HTTPFS).

Layer 2 — 6 Canonical Auto-Detecting Security Telemetry Adapters (`parse_telemetry_file`, `ingest_telemetry_file`):
  1. `sysmon_evtx_ocsf`    — Sysmon / Windows EVTX / OCSF (1007) / ECS JSONL
  2. `zeek_suricata_eve`   — Zeek (`conn`/`dns`/`ssl`/`http` JSONL & TSV) + Suricata `eve.json`
  3. `cloud_identity_audit`— AWS CloudTrail, GCP Audit Logs & M365 Entra ID JSONL/JSON
  4. `maco_sandbox_config` — CCCS `MACO` standard malware configs + `CAPEv2`/`Triage`/`ANY.RUN` JSON
  5. `email_phishing_eml`  — RFC 5322 `.eml` / MIME phishing forensics (hops, SPF/DKIM/DMARC, attachments)
  6. `tip_stix_misp`       — OASIS STIX 2.1 Bundles & MISP Event JSON

Every ingested telemetry dump flows through `SidecarInvestigationKernel.record_evidence()` for
Stage-1 ML prompt-injection quarantine, Pivot Hygiene, Bell-LaPadula sensitive token registration,
and immutable SHA-256 `EvidenceReceipt` minting.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import email
from email import policy as email_policy
import gzip
import hashlib
import ipaddress
import json
import math
from pathlib import Path
import re
import sqlite3
from typing import Any
from urllib.parse import urlparse

from ..models import EntityType, TLPLevel, utcnow_iso
from ..sidecar import SidecarInvestigationKernel
from ..storage import DualGraphStore


# =============================================================================
# Strict Read-Only SQL Firewall for DuckDB Out-of-Core Telemetry Queries
# =============================================================================
_FORBIDDEN_SQL_RE = re.compile(
    r"\b(?:COPY|ATTACH|DETACH|LOAD|INSTALL|EXPORT|IMPORT|PRAGMA|CALL|SET|RESET|"
    r"DROP|DELETE|INSERT|UPDATE|REPLACE|CREATE|ALTER|TRUNCATE|MERGE|VACUUM|"
    r"CHECKPOINT|FORCE|READ_TEXT|READ_BLOB|READ_CSV|READ_CSV_AUTO|READ_JSON|"
    r"READ_JSON_AUTO|READ_NDJSON|READ_NDJSON_AUTO|READ_PARQUET|READ_XLSX|"
    r"SNIFF_CSV|PARQUET_METADATA|PARQUET_SCHEMA|PARQUET_FILE_METADATA|"
    r"PARQUET_KV_METADATA|GLOB|GETENV|CURRENT_SETTING|DUCKDB_SETTINGS|"
    r"DUCKDB_SECRETS|DUCKDB_EXTENSIONS|DUCKDB_DATABASES|SQLITE_SCAN|"
    r"SQLITE_ATTACH|POSTGRES_SCAN|MYSQL_SCAN|ICEBERG_SCAN|DELTA_SCAN|"
    r"HTTPFS|SECRET|CREATE_SECRET)\b",
    re.I,
)
_FILE_AS_TABLE_RE = re.compile(
    r"\b(?:FROM|JOIN)\s+(?:'|\"[^\"]*(?:/|\\|\.\.)[^\"]*\")",
    re.I,
)

_IPV4_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b")
_URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.I)
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
_TG_BOT_RE = re.compile(r"\b\d{8,12}:[A-Za-z0-9_-]{30,45}\b")
_DISCORD_WH_RE = re.compile(r"https?://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", re.I)
_ETH_CONTRACT_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")

# High-signal endpoint execution / LOLBin / ClickFix / credential-theft patterns
_SUSPICIOUS_CMD_RE = re.compile(
    r"(?:powershell[^\n]{0,60}(?:-enc|-encodedcommand|-w\s+hidden|iex\b|downloadstring|frombase64string)|"
    r"\bmshta(?:\.exe)?\s+https?://|\bcertutil(?:\.exe)?\s+-(?:urlcache|decode)|"
    r"\brundll32(?:\.exe)?\b|\bregsvr32(?:\.exe)?\s+/s\s+/n|\bosascript\s+-e\b|"
    r"curl[^\n]{0,80}\|\s*(?:sh|bash|zsh)|comsvcs\.dll|lsass|ntds\.dit|procdump|"
    r"chrome\\user data\\default\\login data|local state|vssadmin\s+delete)",
    re.I,
)

# High-risk CloudTrail / GCP / Entra ID control-plane actions
_HIGH_RISK_CLOUD_EVENTS: frozenset[str] = frozenset(
    {
        "createaccesskey", "createuser", "attachuserpolicy", "attachrolepolicy", "putrolepolicy",
        "putuserpolicy", "updateloginprofile", "authorizesecuritygroupingress", "getsecretvalue",
        "stoplogging", "deletetrail", "putbucketpolicy", "assumerole", "consolelogin",
        "addapplicationpassword", "consenttoapplication", "addappRoleAssignment",
        "setiamPolicy", "iam.serviceaccountkeys.create", "grantconsent",
    }
)
_HIGH_RISK_CLOUD_EVENTS_LOW: frozenset[str] = frozenset(x.lower() for x in _HIGH_RISK_CLOUD_EVENTS)

# ClickFix / FakeCAPTCHA / HTML smuggling email & web lure markers
_CLICKFIX_LURE_RE = re.compile(
    r"(?:press\s+win\s*\+\s*r|windows\s*\+\s*r|ctrl\s*\+\s*v|verify\s+you\s+are\s+human|"
    r"i\s+am\s+not\s+a\s+robot|paste\s+into\s+terminal|open\s+terminal\s+and\s+paste|"
    r"clipboard\.writeText|mshta\s+http)",
    re.I,
)


def validate_readonly_sql(sql: str) -> str:
    """Strictly validate that a DuckDB/SQLite telemetry triage query is single-statement read-only."""
    cleaned = re.sub(r"--[^\n]*", " ", sql or "")
    cleaned = re.sub(r"/\*[\s\S]*?\*/", " ", cleaned).strip()
    if cleaned.endswith(";"):
        cleaned = cleaned[:-1].strip()
    if not cleaned:
        raise ValueError("SQL query must not be empty.")
    if ";" in cleaned:
        raise ValueError("Multi-statement SQL queries are blocked for security.")
    head = cleaned.split(None, 1)[0].upper()
    if head not in ("SELECT", "WITH", "DESCRIBE", "SUMMARIZE"):
        raise ValueError(f"Only read-only SELECT/WITH/DESCRIBE queries are permitted (got '{head}').")
    bad = _FORBIDDEN_SQL_RE.search(cleaned)
    if bad:
        raise ValueError(f"Forbidden SQL keyword '{bad.group(0).upper()}' blocked by read-only telemetry guard.")
    if _FILE_AS_TABLE_RE.search(cleaned):
        raise ValueError("Direct file-path table references are blocked by read-only telemetry guard; query the bound 'telemetry' view only.")
    return cleaned


def _sha256_file_chunked(path: Path, chunk_size: int = 65536) -> str:
    """Compute SHA-256 digest streaming in fixed-size chunks so multi-GB dumps never exhaust RAM."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _is_private_ip(val: str) -> bool:
    try:
        ip = ipaddress.ip_address(val.strip())
        return bool(ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        return False


def _open_text_maybe_gz(path: Path, max_bytes: int = 2_000_000) -> str:
    if path.suffix.lower() == ".gz":
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as fh:
            return fh.read(max_bytes)
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        return fh.read(max_bytes)


def _load_json_or_jsonl_records(path: Path, max_records: int = 5000) -> list[dict[str, Any]]:
    raw = _open_text_maybe_gz(path).strip()
    if not raw:
        return []
    # Try whole-document JSON first
    if raw[0] in "{[":
        try:
            obj = json.loads(raw)
            if isinstance(obj, list):
                return [x for x in obj[:max_records] if isinstance(x, dict)]
            if isinstance(obj, dict):
                # CloudTrail envelope {"Records": [...]}
                if isinstance(obj.get("Records"), list):
                    return [x for x in obj["Records"][:max_records] if isinstance(x, dict)]
                return [obj]
        except json.JSONDecodeError:
            pass
    # Fall back to JSONL / NDJSON
    out: list[dict[str, Any]] = []
    for line in raw.splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        try:
            item = json.loads(s)
            if isinstance(item, dict):
                out.append(item)
                if len(out) >= max_records:
                    break
        except json.JSONDecodeError:
            continue
    return out


def _load_zeek_tsv_records(raw: str, max_records: int = 5000) -> list[dict[str, Any]]:
    fields: list[str] = []
    sep = "\t"
    records: list[dict[str, Any]] = []
    for line in raw.splitlines():
        if line.startswith("#separator"):
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[1].strip() == r"\x09":
                sep = "\t"
        elif line.startswith("#fields"):
            fields = line.split(sep)[1:]
        elif line.startswith("#") or not line.strip():
            continue
        elif fields:
            vals = line.split(sep)
            rec = {fields[i]: (vals[i] if i < len(vals) else "") for i in range(len(fields))}
            records.append(rec)
            if len(records) >= max_records:
                break
    return records


@dataclass
class DumpSchemaInspection:
    file_path: str
    detected_container: str  # parquet | jsonl | json | csv | tsv | sqlite | eml | zeek_tsv
    detected_adapter: str
    file_size_bytes: int
    row_count: int
    columns: list[dict[str, str]]
    sample_rows: list[dict[str, Any]]
    recommended_sql_queries: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "detected_container": self.detected_container,
            "detected_adapter": self.detected_adapter,
            "file_size_bytes": self.file_size_bytes,
            "row_count": self.row_count,
            "columns": list(self.columns),
            "sample_rows": list(self.sample_rows),
            "recommended_sql_queries": list(self.recommended_sql_queries),
        }


@dataclass
class TelemetryQueryResult:
    file_path: str
    sql: str
    row_count: int
    columns: list[str]
    rows: list[dict[str, Any]]
    truncated: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "file_path": self.file_path,
            "sql": self.sql,
            "row_count": self.row_count,
            "columns": list(self.columns),
            "rows": list(self.rows),
            "truncated": self.truncated,
        }


@dataclass
class ParsedTelemetryArtifact:
    adapter: str
    source_label: str
    file_path: str
    file_sha256: str
    network_zone: str  # internal | external
    admiralty_reliability: str  # A | B | C
    record_count: int
    facts: list[str] = field(default_factory=list)
    entities: list[dict[str, Any]] = field(default_factory=list)
    relationships: list[dict[str, Any]] = field(default_factory=list)
    sensitive_tokens: list[str] = field(default_factory=list)
    highlights: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "adapter": self.adapter,
            "source_label": self.source_label,
            "file_path": self.file_path,
            "file_sha256": self.file_sha256,
            "network_zone": self.network_zone,
            "admiralty_reliability": self.admiralty_reliability,
            "record_count": self.record_count,
            "facts_count": len(self.facts),
            "entities_count": len(self.entities),
            "relationships_count": len(self.relationships),
            "sensitive_tokens_count": len(self.sensitive_tokens),
            "facts": list(self.facts),
            "entities": list(self.entities),
            "relationships": list(self.relationships),
            "highlights": dict(self.highlights),
        }


def detect_telemetry_adapter(
    path: Path,
    raw_head: str = "",
    sample_records: list[dict[str, Any]] | None = None,
) -> str:
    """Auto-detect which of the 6 canonical security telemetry adapters matches a file."""
    suf = path.suffix.lower()
    if suf in (".eml", ".msg") or (
        re.search(r"^(?:From|Received|Return-Path|MIME-Version):", raw_head[:2000], re.M | re.I)
        and "Subject:" in raw_head[:3000]
    ):
        return "email_phishing_eml"

    if raw_head.startswith("#separator") and "#fields" in raw_head[:2000]:
        return "zeek_suricata_eve"

    recs = sample_records or []
    if not recs and suf in (".json", ".jsonl", ".ndjson", ".gz"):
        recs = _load_json_or_jsonl_records(path, max_records=10)

    if recs:
        r0 = recs[0]
        keys_low = {str(k).lower() for k in r0.keys()}

        # 6. TIP Interchange: STIX 2.1 Bundle or MISP Event JSON
        if (r0.get("type") == "bundle" and isinstance(r0.get("objects"), list)) or (
            isinstance(r0.get("Event"), dict) and "Attribute" in r0["Event"]
        ):
            return "tip_stix_misp"

        # 4. Malware Configs & Sandboxes: CCCS MACO or CAPEv2 / Triage / ANY.RUN
        if ("family" in keys_low and ({"http", "tcp", "campaign_id", "mutex", "binaries", "category", "inject_exe"} & keys_low)) or (
            {"signatures", "behavior"} <= keys_low
        ) or ("cape_yara" in keys_low) or ("sample" in keys_low and "extracted" in keys_low):
            return "maco_sandbox_config"

        # 3. Cloud & Identity Audit: CloudTrail / GCP Audit / M365 Entra ID
        if {"eventsource", "eventname"} <= keys_low or "useridentity" in keys_low or "protopayload" in keys_low or "userprincipalname" in keys_low:
            return "cloud_identity_audit"

        # 2. Network: Zeek JSON or Suricata EVE JSON
        if ("id.orig_h" in keys_low or "id.resp_h" in keys_low) or (
            "event_type" in keys_low and ({"src_ip", "dest_ip", "alert", "flow_id"} & keys_low)
        ):
            return "zeek_suricata_eve"

        # 1. Endpoint: Sysmon / Windows EVTX / OCSF (1007) / ECS
        if (
            {"image", "commandline"} & keys_low
            or {"command_line", "parent_image"} & keys_low
            or "eventid" in keys_low
            or "event_id" in keys_low
            or (r0.get("class_uid") in (1007, 1001, 4001) and "process" in keys_low)
            or "winlog" in keys_low
        ):
            return "sysmon_evtx_ocsf"

    return "generic_tabular_duckdb"


# =============================================================================
# 6 Canonical Telemetry Adapters
# =============================================================================
def _parse_sysmon_evtx_ocsf(path: Path, file_sha: str, records: list[dict[str, Any]]) -> ParsedTelemetryArtifact:
    facts: list[str] = []
    entities: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    sensitive: set[str] = set()
    seen_ents: set[tuple[str, str]] = set()
    suspicious_procs: list[dict[str, str]] = []
    c2_ips: set[str] = set()
    c2_domains: set[str] = set()
    hosts: set[str] = set()

    def _add_ent(et: str, val: str, disp: str = "hunting_lead", attrs: dict[str, Any] | None = None) -> None:
        v = val.strip()
        if not v:
            return
        k = (et, v.lower())
        if k not in seen_ents:
            seen_ents.add(k)
            entities.append({"type": et, "value": v, "disposition": disp, "attributes": attrs or {}})

    for rec in records:
        # Support flat Sysmon JSONL, ECS (`winlog.event_data`), and OCSF (`process`, `device`, `dst_endpoint`)
        ev_data = (rec.get("winlog") or {}).get("event_data") if isinstance(rec.get("winlog"), dict) else {}
        proc_obj = rec.get("process") if isinstance(rec.get("process"), dict) else {}
        dev_obj = rec.get("device") if isinstance(rec.get("device"), dict) else {}
        dst_obj = rec.get("dst_endpoint") if isinstance(rec.get("dst_endpoint"), dict) else {}

        host = str(rec.get("Computer") or rec.get("computer") or dev_obj.get("hostname") or (rec.get("host") or {}).get("name") or "").strip()
        if host:
            hosts.add(host)
            sensitive.add(host)

        ev_id = str(rec.get("EventID") or rec.get("event_id") or rec.get("class_uid") or "")
        image = str(rec.get("Image") or rec.get("image") or ev_data.get("Image") or proc_obj.get("name") or "").strip()
        cmd = str(rec.get("CommandLine") or rec.get("command_line") or ev_data.get("CommandLine") or proc_obj.get("cmd_line") or "").strip()
        parent = str(rec.get("ParentImage") or rec.get("parent_image") or ev_data.get("ParentImage") or "").strip()
        dst_ip = str(rec.get("DestinationIp") or rec.get("destination_ip") or ev_data.get("DestinationIp") or dst_obj.get("ip") or "").strip()
        dst_port = str(rec.get("DestinationPort") or rec.get("destination_port") or ev_data.get("DestinationPort") or dst_obj.get("port") or "").strip()
        query_name = str(rec.get("QueryName") or rec.get("query_name") or ev_data.get("QueryName") or "").strip()
        hashes_str = str(rec.get("Hashes") or rec.get("hashes") or ev_data.get("Hashes") or "")

        if cmd and _SUSPICIOUS_CMD_RE.search(cmd):
            suspicious_procs.append({"host": host or "unknown_host", "event_id": ev_id, "parent": parent, "image": image, "cmd": cmd[:260]})
            for url_m in _URL_RE.findall(cmd):
                _add_ent("url", url_m, disp="confirmed_ioc", attrs={"source": "sysmon_cmdline"})
                parsed_u = urlparse(url_m)
                if parsed_u.hostname:
                    if _IPV4_RE.fullmatch(parsed_u.hostname):
                        c2_ips.add(parsed_u.hostname)
                    else:
                        c2_domains.add(parsed_u.hostname)
            for ip_m in _IPV4_RE.findall(cmd):
                if _is_private_ip(ip_m):
                    sensitive.add(ip_m)
                else:
                    c2_ips.add(ip_m)
                    _add_ent("ip", ip_m, disp="confirmed_ioc", attrs={"source": "sysmon_cmdline"})

        if dst_ip:
            if _is_private_ip(dst_ip):
                sensitive.add(dst_ip)
                _add_ent("ip", dst_ip, disp="hunting_lead", attrs={"role": "internal_endpoint"})
            else:
                c2_ips.add(dst_ip)
                _add_ent("ip", dst_ip, disp="confirmed_ioc", attrs={"dst_port": dst_port, "process": image})

        if query_name and "." in query_name:
            c2_domains.add(query_name.rstrip("."))
            _add_ent("domain", query_name.rstrip("."), disp="hunting_lead", attrs={"source": "sysmon_dns"})

        for h in _SHA256_RE.findall(hashes_str):
            _add_ent("sha256", h.lower(), disp="confirmed_ioc" if (cmd and _SUSPICIOUS_CMD_RE.search(cmd)) else "hunting_lead", attrs={"image": image})

    if suspicious_procs:
        for sp in suspicious_procs[:8]:
            facts.append(
                f"Sysmon/OCSF suspicious execution on host '{sp['host']}' (EventID={sp['event_id']}, "
                f"parent={sp['parent'] or 'n/a'} -> image={sp['image']}): `{sp['cmd']}`"
            )
    if c2_ips:
        facts.append(f"Sysmon/OCSF telemetry observed {len(c2_ips)} external destination IP(s): {', '.join(sorted(c2_ips)[:10])}.")
    if c2_domains:
        facts.append(f"Sysmon/OCSF telemetry observed {len(c2_domains)} external domain(s): {', '.join(sorted(c2_domains)[:10])}.")
    if not facts:
        facts.append(f"Ingested {len(records)} Sysmon/EVTX/OCSF endpoint records across {len(hosts)} host(s); no suspicious LOLBin rules fired.")

    return ParsedTelemetryArtifact(
        adapter="sysmon_evtx_ocsf",
        source_label="sysmon_evtx_ocsf",
        file_path=str(path),
        file_sha256=file_sha,
        network_zone="internal",
        admiralty_reliability="A",
        record_count=len(records),
        facts=facts,
        entities=entities,
        relationships=relationships,
        sensitive_tokens=sorted(sensitive),
        highlights={
            "hosts_observed": sorted(hosts)[:10],
            "suspicious_executions": len(suspicious_procs),
            "external_ips": sorted(c2_ips)[:15],
            "external_domains": sorted(c2_domains)[:15],
        },
    )


def _parse_zeek_suricata_eve(path: Path, file_sha: str, records: list[dict[str, Any]]) -> ParsedTelemetryArtifact:
    facts: list[str] = []
    entities: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    sensitive: set[str] = set()
    seen_ents: set[tuple[str, str]] = set()
    alerts: list[str] = []
    high_entropy_domains: set[str] = set()
    ja3_hashes: set[str] = set()
    sni_hosts: set[str] = set()
    ext_ips: set[str] = set()

    def _add_ent(et: str, val: str, disp: str = "hunting_lead", attrs: dict[str, Any] | None = None) -> None:
        v = val.strip()
        if not v:
            return
        k = (et, v.lower())
        if k not in seen_ents:
            seen_ents.add(k)
            entities.append({"type": et, "value": v, "disposition": disp, "attributes": attrs or {}})

    for rec in records:
        src_ip = str(rec.get("src_ip") or rec.get("id.orig_h") or "").strip()
        dst_ip = str(rec.get("dest_ip") or rec.get("id.resp_h") or "").strip()
        dst_port = rec.get("dest_port") or rec.get("id.resp_p")

        if src_ip and _is_private_ip(src_ip):
            sensitive.add(src_ip)
        if dst_ip:
            if _is_private_ip(dst_ip):
                sensitive.add(dst_ip)
            else:
                ext_ips.add(dst_ip)

        # Suricata Alert
        alert = rec.get("alert") if isinstance(rec.get("alert"), dict) else None
        if alert:
            sig = str(alert.get("signature") or "unknown_alert")
            sev = alert.get("severity", "")
            alerts.append(f"{sig} (sev={sev}, dst={dst_ip}:{dst_port})")
            if dst_ip and not _is_private_ip(dst_ip):
                _add_ent("ip", dst_ip, disp="confirmed_ioc", attrs={"suricata_signature": sig, "dst_port": dst_port})

        # DNS (Zeek dns.log or Suricata dns)
        dns_obj = rec.get("dns") if isinstance(rec.get("dns"), dict) else {}
        qname = str(rec.get("query") or dns_obj.get("rrname") or "").strip().rstrip(".")
        rcode = str(rec.get("rcode_name") or dns_obj.get("rcode") or "").upper()
        if qname and "." in qname:
            first_label = qname.split(".")[0]
            ent = _shannon_entropy(first_label)
            if ent >= 3.6 and len(first_label) >= 12 or rcode == "NXDOMAIN":
                high_entropy_domains.add(qname)
                _add_ent("domain", qname, disp="confirmed_ioc" if ent >= 3.8 else "hunting_lead", attrs={"dns_entropy": round(ent, 2), "rcode": rcode})
            else:
                _add_ent("domain", qname, disp="hunting_lead", attrs={"source": "zeek_dns"})

        # TLS / SSL (Zeek ssl.log or Suricata tls)
        tls_obj = rec.get("tls") if isinstance(rec.get("tls"), dict) else {}
        sni = str(rec.get("server_name") or tls_obj.get("sni") or "").strip()
        ja3 = str(rec.get("ja3") or (tls_obj.get("ja3") or {}).get("hash") if isinstance(tls_obj.get("ja3"), dict) else (rec.get("ja3") or tls_obj.get("ja3") or "")).strip()
        tls_sub = str(rec.get("subject") or tls_obj.get("subject") or "").strip()
        if sni:
            sni_hosts.add(sni)
            _add_ent("domain", sni, disp="hunting_lead", attrs={"tls_subject": tls_sub, "ja3": ja3})
            if dst_ip and not _is_private_ip(dst_ip):
                _add_ent("ip", dst_ip, disp="hunting_lead", attrs={"tls_sni": sni, "tls_subject": tls_sub, "ja3": ja3})
                relationships.append({"source_type": "domain", "source_value": sni, "target_type": "ip", "target_value": dst_ip, "rel_type": "resolves_to"})
        if ja3 and len(ja3) >= 16:
            ja3_hashes.add(ja3)
            _add_ent("ja4_fingerprint", ja3, disp="hunting_lead", attrs={"sni": sni})

        # Zeek conn.log asymmetric exfiltration check
        try:
            orig_b = int(rec.get("orig_bytes") or 0)
            resp_b = int(rec.get("resp_bytes") or 0)
            if orig_b >= 5_000_000 and orig_b > (resp_b * 5) and dst_ip and not _is_private_ip(dst_ip):
                facts.append(f"Zeek asymmetric outbound transfer to {dst_ip}:{dst_port} (orig_bytes={orig_b:,}, resp_bytes={resp_b:,}).")
                _add_ent("ip", dst_ip, disp="confirmed_ioc", attrs={"orig_bytes": orig_b, "resp_bytes": resp_b})
        except (ValueError, TypeError):
            pass

    if alerts:
        facts.append(f"Suricata EVE raised {len(alerts)} IDS alert(s): {'; '.join(alerts[:6])}.")
    if high_entropy_domains:
        facts.append(f"Network DNS telemetry flagged {len(high_entropy_domains)} high-entropy/NXDOMAIN domain(s): {', '.join(sorted(high_entropy_domains)[:8])}.")
    if ja3_hashes:
        facts.append(f"TLS inspection captured {len(ja3_hashes)} JA3/JA4 fingerprint(s) across SNIs ({', '.join(sorted(sni_hosts)[:6])}).")
    if not facts:
        facts.append(f"Ingested {len(records)} Zeek/Suricata network records ({len(ext_ips)} external IPs).")

    return ParsedTelemetryArtifact(
        adapter="zeek_suricata_eve",
        source_label="zeek_suricata_eve",
        file_path=str(path),
        file_sha256=file_sha,
        network_zone="internal",
        admiralty_reliability="A",
        record_count=len(records),
        facts=facts,
        entities=entities,
        relationships=relationships,
        sensitive_tokens=sorted(sensitive),
        highlights={
            "alerts_count": len(alerts),
            "high_entropy_domains": sorted(high_entropy_domains)[:10],
            "ja3_fingerprints": sorted(ja3_hashes)[:10],
            "external_ips": sorted(ext_ips)[:15],
        },
    )


def _parse_cloud_identity_audit(path: Path, file_sha: str, records: list[dict[str, Any]]) -> ParsedTelemetryArtifact:
    facts: list[str] = []
    entities: list[dict[str, Any]] = []
    sensitive: set[str] = set()
    seen_ents: set[tuple[str, str]] = set()
    high_risk_hits: list[str] = []
    denied_count = 0
    src_ips: set[str] = set()
    principals: set[str] = set()

    def _add_ent(et: str, val: str, disp: str = "hunting_lead", attrs: dict[str, Any] | None = None) -> None:
        v = val.strip()
        if not v:
            return
        k = (et, v.lower())
        if k not in seen_ents:
            seen_ents.add(k)
            entities.append({"type": et, "value": v, "disposition": disp, "attributes": attrs or {}})

    for rec in records:
        ev_name = str(
            rec.get("eventName")
            or (rec.get("protoPayload") or {}).get("methodName")
            or rec.get("activityDisplayName")
            or ""
        ).strip()
        src_ip = str(
            rec.get("sourceIPAddress")
            or rec.get("ipAddress")
            or ((rec.get("protoPayload") or {}).get("requestMetadata") or {}).get("callerIp")
            or ""
        ).strip()
        uid = rec.get("userIdentity") if isinstance(rec.get("userIdentity"), dict) else {}
        principal = str(
            uid.get("userName")
            or uid.get("arn")
            or rec.get("userPrincipalName")
            or ((rec.get("protoPayload") or {}).get("authenticationInfo") or {}).get("principalEmail")
            or ""
        ).strip()
        err_code = str(rec.get("errorCode") or "").strip()
        ua = str(rec.get("userAgent") or "").strip()

        if principal:
            principals.add(principal)
            sensitive.add(principal)
        if err_code in ("AccessDenied", "UnauthorizedOperation", "Client.UnauthorizedOperation"):
            denied_count += 1

        is_risk = ev_name.lower() in _HIGH_RISK_CLOUD_EVENTS_LOW
        if src_ip and _IPV4_RE.fullmatch(src_ip):
            if _is_private_ip(src_ip):
                sensitive.add(src_ip)
            else:
                src_ips.add(src_ip)
                _add_ent("ip", src_ip, disp="confirmed_ioc" if is_risk else "hunting_lead", attrs={"event_name": ev_name, "user_agent": ua[:80]})

        if is_risk:
            high_risk_hits.append(f"{ev_name} by {principal or 'unknown'} from {src_ip or 'n/a'} (ua={ua[:40]})")

    if high_risk_hits:
        facts.append(f"Cloud/Identity audit flagged {len(high_risk_hits)} high-risk control-plane event(s): {'; '.join(high_risk_hits[:6])}.")
    if denied_count >= 3:
        facts.append(f"Observed {denied_count} AccessDenied/UnauthorizedOperation enumeration errors across cloud audit logs.")
    if not facts:
        facts.append(f"Ingested {len(records)} Cloud/Identity audit records ({len(src_ips)} external caller IPs).")

    return ParsedTelemetryArtifact(
        adapter="cloud_identity_audit",
        source_label="cloud_identity_audit",
        file_path=str(path),
        file_sha256=file_sha,
        network_zone="internal",
        admiralty_reliability="A",
        record_count=len(records),
        facts=facts,
        entities=entities,
        sensitive_tokens=sorted(sensitive),
        highlights={
            "high_risk_events": len(high_risk_hits),
            "access_denied_count": denied_count,
            "principals": sorted(principals)[:10],
            "external_caller_ips": sorted(src_ips)[:15],
        },
    )


def _parse_maco_sandbox_config(path: Path, file_sha: str, records: list[dict[str, Any]]) -> ParsedTelemetryArtifact:
    """Parse CCCS MACO standard malware configurations & CAPEv2/Triage/ANY.RUN JSON."""
    facts: list[str] = []
    entities: list[dict[str, Any]] = []
    relationships: list[dict[str, Any]] = []
    seen_ents: set[tuple[str, str]] = set()
    families: set[str] = set()
    campaigns: set[str] = set()
    mutexes: set[str] = set()
    c2_endpoints: list[str] = []
    onchain_contracts: set[str] = set()

    def _add_ent(et: str, val: str, disp: str = "confirmed_ioc", attrs: dict[str, Any] | None = None) -> None:
        v = val.strip()
        if not v:
            return
        k = (et, v.lower())
        if k not in seen_ents:
            seen_ents.add(k)
            entities.append({"type": et, "value": v, "disposition": disp, "attributes": attrs or {}})

    for rec in records:
        fam = str(rec.get("family") or "").strip()
        ver = str(rec.get("version") or "").strip()
        if fam:
            families.add(fam)
            _add_ent("malware", fam, disp="confirmed_ioc", attrs={"version": ver, "category": rec.get("category") or []})

        for cid in rec.get("campaign_id") or []:
            c_str = str(cid).strip()
            if c_str:
                campaigns.add(c_str)
                _add_ent("campaign", c_str, disp="confirmed_ioc", attrs={"malware_family": fam})
                if fam:
                    relationships.append({"source_type": "campaign", "source_value": c_str, "target_type": "malware", "target_value": fam, "rel_type": "uses_malware"})

        for mx in rec.get("mutex") or []:
            if str(mx).strip():
                mutexes.add(str(mx).strip())

        # MACO http endpoints
        for h_item in rec.get("http") or []:
            if not isinstance(h_item, dict):
                continue
            uri = str(h_item.get("uri") or "").strip()
            host = str(h_item.get("host") or "").strip()
            usage = str(h_item.get("usage") or "c2")
            if uri:
                c2_endpoints.append(uri)
                _add_ent("url", uri, disp="confirmed_ioc", attrs={"usage": usage, "malware_family": fam})
                pu = urlparse(uri)
                if pu.hostname and not host:
                    host = pu.hostname
            if host:
                et = "ip" if _IPV4_RE.fullmatch(host) else "domain"
                _add_ent(et, host, disp="confirmed_ioc", attrs={"usage": usage, "malware_family": fam})
                if fam:
                    relationships.append({"source_type": "malware", "source_value": fam, "target_type": et, "target_value": host, "rel_type": "communicates_with"})

        # MACO tcp endpoints
        for t_item in rec.get("tcp") or []:
            if not isinstance(t_item, dict):
                continue
            sip = str(t_item.get("server_ip") or t_item.get("server_domain") or "").strip()
            port = t_item.get("port")
            usage = str(t_item.get("usage") or "c2")
            if sip:
                c2_endpoints.append(f"{sip}:{port}" if port else sip)
                et = "ip" if _IPV4_RE.fullmatch(sip) else "domain"
                _add_ent(et, sip, disp="confirmed_ioc", attrs={"port": port, "usage": usage, "malware_family": fam})
                if fam:
                    relationships.append({"source_type": "malware", "source_value": fam, "target_type": et, "target_value": sip, "rel_type": "communicates_with"})

        # MACO encryption & other (Telegram bots, Discord webhooks, EtherHiding smart contracts, watermarks)
        blob = json.dumps(rec, ensure_ascii=False)
        for tg in _TG_BOT_RE.findall(blob):
            _add_ent("telegram_bot", tg, disp="confirmed_ioc", attrs={"malware_family": fam})
        for dw in _DISCORD_WH_RE.findall(blob):
            _add_ent("discord_webhook", dw, disp="confirmed_ioc", attrs={"malware_family": fam})
        for eth in _ETH_CONTRACT_RE.findall(blob):
            onchain_contracts.add(eth)
        for h256 in _SHA256_RE.findall(blob):
            _add_ent("sha256", h256.lower(), disp="confirmed_ioc", attrs={"malware_family": fam})

        # CAPEv2 signatures & network fallback
        for sig in (rec.get("signatures") or [])[:10]:
            if isinstance(sig, dict) and sig.get("name"):
                facts.append(f"Sandbox signature '{sig['name']}' (severity={sig.get('severity', 'n/a')}): {str(sig.get('description', ''))[:160]}")

        enc_notes: list[str] = []
        for b_item in rec.get("binaries") or []:
            if isinstance(b_item, dict) and isinstance(b_item.get("encryption"), dict):
                enc = b_item["encryption"]
                enc_notes.append(f"{enc.get('algorithm', '?')}/{enc.get('mode', '?')}")

        if fam:
            facts.append(
                f"MACO malware config extracted for family '{fam}'"
                + (f" v{ver}" if ver else "")
                + (f", campaign_id={sorted(campaigns)[:3]}" if campaigns else "")
                + (f", c2={c2_endpoints[:5]}" if c2_endpoints else "")
                + (f", mutex={sorted(mutexes)[:3]}" if mutexes else "")
                + (f", encryption={enc_notes[:3]}" if enc_notes else "")
                + "."
            )
        if onchain_contracts:
            facts.append(f"Detected on-chain/EtherHiding smart-contract address(es) in config: {', '.join(sorted(onchain_contracts)[:4])}.")

    if not facts:
        facts.append(f"Ingested {len(records)} malware/sandbox config record(s).")

    return ParsedTelemetryArtifact(
        adapter="maco_sandbox_config",
        source_label="maco_sandbox_config",
        file_path=str(path),
        file_sha256=file_sha,
        network_zone="external",
        admiralty_reliability="B",
        record_count=len(records),
        facts=facts,
        entities=entities,
        relationships=relationships,
        highlights={
            "families": sorted(families),
            "campaigns": sorted(campaigns),
            "mutexes": sorted(mutexes),
            "c2_endpoints": c2_endpoints[:15],
            "onchain_contracts": sorted(onchain_contracts),
        },
    )


def _parse_email_phishing_eml(path: Path, file_sha: str) -> ParsedTelemetryArtifact:
    """Parse RFC 5322 `.eml` phishing email (hops, SPF/DKIM/DMARC, Reply-To spoof, ClickFix lures, attachments)."""
    raw_bytes = path.read_bytes()
    msg = email.message_from_bytes(raw_bytes, policy=email_policy.default)

    from_hdr = str(msg.get("From") or "").strip()
    reply_to = str(msg.get("Reply-To") or "").strip()
    subject = str(msg.get("Subject") or "").strip()
    auth_res = str(msg.get("Authentication-Results") or "").strip()
    received_hdrs = [str(h) for h in (msg.get_all("Received") or [])]

    facts: list[str] = []
    entities: list[dict[str, Any]] = []
    sensitive: set[str] = set()
    seen_ents: set[tuple[str, str]] = set()
    hop_ips: list[str] = []
    urls_found: list[str] = []
    attachments: list[dict[str, str]] = []
    body_chunks: list[str] = []

    def _add_ent(et: str, val: str, disp: str = "confirmed_ioc", attrs: dict[str, Any] | None = None) -> None:
        v = val.strip()
        if not v:
            return
        k = (et, v.lower())
        if k not in seen_ents:
            seen_ents.add(k)
            entities.append({"type": et, "value": v, "disposition": disp, "attributes": attrs or {}})

    # Recipient addresses are victim observables -> register in Bell-LaPadula sensitive set
    for rcpt_hdr in ("To", "Cc", "Delivered-To"):
        rcpt_val = str(msg.get(rcpt_hdr) or "")
        for em in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", rcpt_val):
            sensitive.add(em.lower())

    for rh in received_hdrs:
        for ip_m in _IPV4_RE.findall(rh):
            if _is_private_ip(ip_m):
                sensitive.add(ip_m)
            elif ip_m not in hop_ips:
                hop_ips.append(ip_m)
                _add_ent("ip", ip_m, disp="hunting_lead", attrs={"source": "eml_received_hop"})

    for part in msg.walk():
        disp = str(part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        ctype = str(part.get_content_type() or "").lower()
        if disp == "attachment" or fname:
            payload = part.get_payload(decode=True) or b""
            sha = hashlib.sha256(payload).hexdigest()
            attachments.append({"filename": str(fname or "unnamed"), "content_type": ctype, "sha256": sha})
            _add_ent("sha256", sha, disp="confirmed_ioc", attrs={"filename": str(fname or "unnamed"), "source": "eml_attachment"})
        elif ctype in ("text/plain", "text/html"):
            try:
                content = part.get_content()
                if isinstance(content, str):
                    body_chunks.append(content)
            except Exception:
                pass

    full_body = "\n".join(body_chunks)
    for u in sorted(set(_URL_RE.findall(full_body)))[:20]:
        urls_found.append(u)
        _add_ent("url", u, disp="confirmed_ioc", attrs={"source": "eml_body"})
        pu = urlparse(u)
        if pu.hostname:
            _add_ent("ip" if _IPV4_RE.fullmatch(pu.hostname) else "domain", pu.hostname, disp="confirmed_ioc", attrs={"source": "eml_body"})

    spoof_mismatch = bool(reply_to and from_hdr and reply_to.lower() not in from_hdr.lower())
    clickfix_hit = bool(_CLICKFIX_LURE_RE.search(full_body))
    auth_fail = bool(re.search(r"(?:spf|dkim|dmarc)=(?:fail|softfail|none)", auth_res, re.I))

    facts.append(f"Phishing .eml parsed: Subject='{subject[:100]}', From='{from_hdr[:80]}'" + (f", Reply-To='{reply_to[:80]}' (SPOOF MISMATCH)" if spoof_mismatch else "") + ".")
    if auth_res:
        facts.append(f"Email Authentication-Results: {auth_res[:180]}" + (" [AUTH FAILURE DETECTED]" if auth_fail else "") + ".")
    if hop_ips:
        facts.append(f"External Received hop IP(s) ({len(hop_ips)}): {', '.join(hop_ips[:6])}.")
    if urls_found:
        facts.append(f"Extracted {len(urls_found)} embedded URL(s) from email body.")
    if clickfix_hit:
        facts.append("HIGH-SIGNAL LURE: Email body matches ClickFix / FakeCAPTCHA clipboard execution pattern.")
    if attachments:
        facts.append(f"Extracted {len(attachments)} attachment(s): " + ", ".join(f"{a['filename']} (sha256={a['sha256'][:16]}...)" for a in attachments[:5]) + ".")

    return ParsedTelemetryArtifact(
        adapter="email_phishing_eml",
        source_label="email_phishing_eml",
        file_path=str(path),
        file_sha256=file_sha,
        network_zone="internal",
        admiralty_reliability="A",
        record_count=1,
        facts=facts,
        entities=entities,
        sensitive_tokens=sorted(sensitive),
        highlights={
            "subject": subject[:120],
            "from": from_hdr[:120],
            "reply_to_mismatch": spoof_mismatch,
            "auth_failure": auth_fail,
            "clickfix_lure": clickfix_hit,
            "hop_ips": hop_ips[:8],
            "attachments": attachments,
            "urls_count": len(urls_found),
        },
    )


def _parse_tip_stix_misp(path: Path, file_sha: str, records: list[dict[str, Any]]) -> ParsedTelemetryArtifact:
    """Ingest OASIS STIX 2.1 Bundles or MISP Event JSON cleanly into canonical Kermion entities."""
    facts: list[str] = []
    entities: list[dict[str, Any]] = []
    seen_ents: set[tuple[str, str]] = set()
    rec = records[0] if records else {}
    subformat = "unknown"

    def _add_ent(et: str, val: str, disp: str = "confirmed_ioc", attrs: dict[str, Any] | None = None) -> None:
        v = val.strip()
        if not v:
            return
        k = (et, v.lower())
        if k not in seen_ents:
            seen_ents.add(k)
            entities.append({"type": et, "value": v, "disposition": disp, "attributes": attrs or {}})

    if rec.get("type") == "bundle" and isinstance(rec.get("objects"), list):
        subformat = "stix_2_1"
        objs = rec["objects"]
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            otype = str(obj.get("type") or "")
            if otype == "indicator":
                pat = str(obj.get("pattern") or "")
                for ip_m in _IPV4_RE.findall(pat):
                    _add_ent("ip", ip_m, attrs={"stix_id": obj.get("id", "")})
                for dom_m in re.findall(r"domain-name:value\s*=\s*'([^']+)'", pat):
                    _add_ent("domain", dom_m, attrs={"stix_id": obj.get("id", "")})
                for h_m in _SHA256_RE.findall(pat):
                    _add_ent("sha256", h_m.lower(), attrs={"stix_id": obj.get("id", "")})
                for u_m in _URL_RE.findall(pat):
                    _add_ent("url", u_m, attrs={"stix_id": obj.get("id", "")})
            elif otype == "ipv4-addr" and obj.get("value"):
                _add_ent("ip", str(obj["value"]))
            elif otype == "domain-name" and obj.get("value"):
                _add_ent("domain", str(obj["value"]))
            elif otype == "url" and obj.get("value"):
                _add_ent("url", str(obj["value"]))
            elif otype == "malware" and obj.get("name"):
                _add_ent("malware", str(obj["name"]))
            elif otype in ("intrusion-set", "threat-actor") and obj.get("name"):
                _add_ent("intrusion_set", str(obj["name"]))
            elif otype == "vulnerability" and obj.get("name"):
                _add_ent("cve", str(obj["name"]).upper())
            elif otype == "attack-pattern":
                for ref in obj.get("external_references") or []:
                    if isinstance(ref, dict) and str(ref.get("external_id", "")).startswith(("T1", "AML.")):
                        _add_ent("attack_pattern", str(ref["external_id"]))
        facts.append(f"Ingested STIX 2.1 bundle ({len(objs)} objects) extracting {len(entities)} canonical CTI entities.")
    elif isinstance(rec.get("Event"), dict):
        subformat = "misp_event"
        ev = rec["Event"]
        info = str(ev.get("info") or "MISP Event")
        attrs_list = list(ev.get("Attribute") or [])
        misp_type_map = {
            "ip-dst": "ip", "ip-src": "ip", "domain": "domain", "hostname": "domain",
            "url": "url", "sha256": "sha256", "vulnerability": "cve", "malware-type": "malware",
        }
        for attr in attrs_list:
            if not isinstance(attr, dict):
                continue
            atype = str(attr.get("type") or "").lower()
            aval = str(attr.get("value") or "").strip()
            to_ids = bool(attr.get("to_ids", True))
            if atype in misp_type_map and aval:
                _add_ent(misp_type_map[atype], aval, disp="confirmed_ioc" if to_ids else "hunting_lead", attrs={"misp_category": attr.get("category", "")})
            elif atype == "ip-dst|port" and "|" in aval:
                _add_ent("ip", aval.split("|", 1)[0], disp="confirmed_ioc" if to_ids else "hunting_lead")
        facts.append(f"Ingested MISP Event '{info}' ({len(attrs_list)} attributes) extracting {len(entities)} canonical CTI entities.")

    return ParsedTelemetryArtifact(
        adapter="tip_stix_misp",
        source_label=f"tip_{subformat}",
        file_path=str(path),
        file_sha256=file_sha,
        network_zone="external",
        admiralty_reliability="B",
        record_count=len(entities),
        facts=facts or ["Ingested TIP bundle with 0 recognized entities."],
        entities=entities,
        highlights={"subformat": subformat, "entities_extracted": len(entities)},
    )


class UniversalTelemetryEngine:
    """Out-of-core DuckDB SQL triage + 6 canonical auto-detecting security telemetry adapters."""

    def _duckdb_source_expr(self, path: Path) -> tuple[str, str]:
        """Return `(container_kind, duckdb_read_sql_expr)` for arbitrary log/table dumps."""
        p_posix = path.resolve().as_posix().replace("'", "''")
        name_low = path.name.lower()
        if name_low.endswith(".parquet"):
            return "parquet", f"read_parquet('{p_posix}')"
        if name_low.endswith((".jsonl", ".ndjson", ".jsonl.gz", ".ndjson.gz")):
            return "jsonl", f"read_json_auto('{p_posix}', format='newline_delimited')"
        if name_low.endswith((".json", ".json.gz")):
            return "json", f"read_json_auto('{p_posix}')"
        if name_low.endswith((".tsv", ".tsv.gz")):
            return "tsv", f"read_csv_auto('{p_posix}', delim='\\t')"
        if name_low.endswith((".csv", ".csv.gz")):
            return "csv", f"read_csv_auto('{p_posix}')"
        raise ValueError(f"Unsupported DuckDB tabular extension for '{path.name}'.")

    def inspect_dump(self, file_path: str | Path, max_sample_rows: int = 3) -> DumpSchemaInspection:
        """Inspect any telemetry dump (Parquet/JSONL/JSON/CSV/TSV/SQLite/.gz/.eml) out-of-core."""
        p = Path(file_path)
        if not p.exists():
            raise FileNotFoundError(f"Telemetry file not found: {p}")
        fsize = p.stat().st_size

        # SQLite database dump inspection (read-only URI mode!)
        if p.suffix.lower() in (".sqlite", ".sqlite3", ".db"):
            conn = sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            try:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                first_tbl = tables[0] if tables else ""
                cols: list[dict[str, str]] = []
                samples: list[dict[str, Any]] = []
                rcount = 0
                if first_tbl:
                    cols = [{"name": str(r[1]), "type": str(r[2] or "TEXT")} for r in conn.execute(f'PRAGMA table_info("{first_tbl}")').fetchall()]
                    rcount = int(conn.execute(f'SELECT COUNT(*) FROM "{first_tbl}"').fetchone()[0])
                    samples = [dict(r) for r in conn.execute(f'SELECT * FROM "{first_tbl}" LIMIT {int(max_sample_rows)}').fetchall()]
                return DumpSchemaInspection(
                    file_path=str(p),
                    detected_container="sqlite",
                    detected_adapter="sqlite_readonly_dump",
                    file_size_bytes=fsize,
                    row_count=rcount,
                    columns=cols,
                    sample_rows=samples,
                    recommended_sql_queries=[{"name": "preview_tables", "sql": f'SELECT * FROM "{first_tbl}" LIMIT 25'}] if first_tbl else [],
                )
            finally:
                conn.close()

        # Check .eml or Zeek TSV before DuckDB
        raw_head = ""
        if p.suffix.lower() != ".parquet":
            raw_head = _open_text_maybe_gz(p, max_bytes=8192)
        adapter = detect_telemetry_adapter(p, raw_head=raw_head)

        if adapter == "email_phishing_eml":
            parsed = self.parse_telemetry_file(p)
            return DumpSchemaInspection(
                file_path=str(p),
                detected_container="eml",
                detected_adapter="email_phishing_eml",
                file_size_bytes=fsize,
                row_count=1,
                columns=[{"name": k, "type": "STRING"} for k in parsed.highlights.keys()],
                sample_rows=[parsed.highlights],
                recommended_sql_queries=[],
            )

        if raw_head.startswith("#separator") and "#fields" in raw_head[:2000]:
            zrecs = _load_zeek_tsv_records(_open_text_maybe_gz(p), max_records=5000)
            cols = [{"name": k, "type": "VARCHAR"} for k in (zrecs[0].keys() if zrecs else [])]
            return DumpSchemaInspection(
                file_path=str(p),
                detected_container="zeek_tsv",
                detected_adapter="zeek_suricata_eve",
                file_size_bytes=fsize,
                row_count=len(zrecs),
                columns=cols,
                sample_rows=zrecs[:max_sample_rows],
                recommended_sql_queries=[],
            )

        import duckdb

        container, read_expr = self._duckdb_source_expr(p)
        con = duckdb.connect(
            database=":memory:",
            config={
                "allow_community_extensions": False,
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
            },
        )
        try:
            con.execute(f"CREATE VIEW telemetry AS SELECT * FROM {read_expr}")
            con.execute("SET allowed_paths = [?]", [str(p.resolve())])
            con.execute("SET enable_external_access = false")
            con.execute("SET lock_configuration = true")
            desc = con.execute("DESCRIBE telemetry").fetchall()
            cols = [{"name": str(r[0]), "type": str(r[1])} for r in desc]
            rcount = int(con.execute("SELECT COUNT(*) FROM telemetry").fetchone()[0])
            sample_cur = con.execute(f"SELECT * FROM telemetry LIMIT {max(1, min(10, int(max_sample_rows)))}")
            col_names = [d[0] for d in sample_cur.description]
            samples = [
                {col_names[i]: (str(v)[:200] if not isinstance(v, (int, float, bool, type(None))) else v) for i, v in enumerate(row)}
                for row in sample_cur.fetchall()
            ]
        finally:
            con.close()

        col_set = {c["name"].lower() for c in cols}
        rec_sql = [{"name": "row_sample", "sql": "SELECT * FROM telemetry LIMIT 25"}]
        if "destinationip" in col_set or "destination_ip" in col_set:
            ip_col = "DestinationIp" if "destinationip" in col_set else "destination_ip"
            rec_sql.append({"name": "top_dst_ips", "sql": f'SELECT "{ip_col}", COUNT(*) AS hits FROM telemetry GROUP BY 1 ORDER BY hits DESC LIMIT 20'})
        elif "dest_ip" in col_set or "id.resp_h" in col_set:
            ip_col = "dest_ip" if "dest_ip" in col_set else "id.resp_h"
            rec_sql.append({"name": "top_network_destinations", "sql": f'SELECT "{ip_col}", COUNT(*) AS hits FROM telemetry GROUP BY 1 ORDER BY hits DESC LIMIT 20'})
        elif "eventname" in col_set:
            rec_sql.append({"name": "top_cloudtrail_actions", "sql": "SELECT eventName, COUNT(*) AS hits FROM telemetry GROUP BY 1 ORDER BY hits DESC LIMIT 20"})

        return DumpSchemaInspection(
            file_path=str(p),
            detected_container=container,
            detected_adapter=adapter,
            file_size_bytes=fsize,
            row_count=rcount,
            columns=cols,
            sample_rows=samples,
            recommended_sql_queries=rec_sql,
        )

    def query_dump(
        self,
        file_path: str | Path,
        sql: str,
        *,
        max_rows: int = 50,
    ) -> TelemetryQueryResult:
        """Execute a strictly read-only SQL query over any large Parquet/JSONL/CSV/TSV/SQLite dump."""
        safe_sql = validate_readonly_sql(sql)
        p = Path(file_path)
        if not p.exists():
            raise FileNotFoundError(f"Telemetry file not found: {p}")

        cap = max(1, min(500, int(max_rows)))

        if p.suffix.lower() in (".sqlite", ".sqlite3", ".db"):
            conn = sqlite3.connect(f"file:{p.resolve().as_posix()}?mode=ro", uri=True)
            conn.row_factory = sqlite3.Row
            try:
                cur = conn.execute(safe_sql)
                fetched = cur.fetchmany(cap + 1)
                truncated = len(fetched) > cap
                rows_slice = fetched[:cap]
                col_names = [d[0] for d in (cur.description or [])]
                return TelemetryQueryResult(
                    file_path=str(p),
                    sql=safe_sql,
                    row_count=len(rows_slice),
                    columns=col_names,
                    rows=[dict(r) for r in rows_slice],
                    truncated=truncated,
                )
            finally:
                conn.close()

        import duckdb

        _, read_expr = self._duckdb_source_expr(p)
        con = duckdb.connect(
            database=":memory:",
            config={
                "allow_community_extensions": False,
                "autoinstall_known_extensions": False,
                "autoload_known_extensions": False,
            },
        )
        try:
            con.execute(f"CREATE VIEW telemetry AS SELECT * FROM {read_expr}")
            con.execute("SET allowed_paths = [?]", [str(p.resolve())])
            con.execute("SET enable_external_access = false")
            con.execute("SET lock_configuration = true")
            cur = con.execute(f"SELECT * FROM ({safe_sql}) AS _q LIMIT {cap + 1}")
            fetched = cur.fetchall()
            truncated = len(fetched) > cap
            rows_slice = fetched[:cap]
            col_names = [d[0] for d in cur.description]
            rows_dicts = [
                {col_names[i]: (v if isinstance(v, (int, float, bool, str, type(None))) else str(v)) for i, v in enumerate(r)}
                for r in rows_slice
            ]
            return TelemetryQueryResult(
                file_path=str(p),
                sql=safe_sql,
                row_count=len(rows_dicts),
                columns=col_names,
                rows=rows_dicts,
                truncated=truncated,
            )
        finally:
            con.close()

    def parse_telemetry_file(self, file_path: str | Path, adapter_override: str | None = None) -> ParsedTelemetryArtifact:
        """Auto-detect and parse any supported security telemetry file into structured CTI observations."""
        p = Path(file_path)
        if not p.exists():
            raise FileNotFoundError(f"Telemetry file not found: {p}")
        file_sha = _sha256_file_chunked(p)

        raw_head = "" if p.suffix.lower() == ".parquet" else _open_text_maybe_gz(p, max_bytes=8192)
        adapter = adapter_override or detect_telemetry_adapter(p, raw_head=raw_head)

        if adapter == "email_phishing_eml":
            return _parse_email_phishing_eml(p, file_sha)

        if raw_head.startswith("#separator") and "#fields" in raw_head[:2000]:
            records = _load_zeek_tsv_records(_open_text_maybe_gz(p))
            return _parse_zeek_suricata_eve(p, file_sha, records)

        records = _load_json_or_jsonl_records(p)
        if adapter == "sysmon_evtx_ocsf":
            return _parse_sysmon_evtx_ocsf(p, file_sha, records)
        if adapter == "zeek_suricata_eve":
            return _parse_zeek_suricata_eve(p, file_sha, records)
        if adapter == "cloud_identity_audit":
            return _parse_cloud_identity_audit(p, file_sha, records)
        if adapter == "maco_sandbox_config":
            return _parse_maco_sandbox_config(p, file_sha, records)
        if adapter == "tip_stix_misp":
            return _parse_tip_stix_misp(p, file_sha, records)

        # Generic fallback: use DuckDB schema summary + quick IOC extraction
        insp = self.inspect_dump(p)
        blob = json.dumps(insp.sample_rows, ensure_ascii=False)
        ents: list[dict[str, Any]] = []
        for ip_m in sorted(set(_IPV4_RE.findall(blob)))[:15]:
            if not _is_private_ip(ip_m):
                ents.append({"type": "ip", "value": ip_m, "disposition": "hunting_lead"})
        for cve_m in sorted({c.upper() for c in _CVE_RE.findall(blob)})[:15]:
            ents.append({"type": "cve", "value": cve_m, "disposition": "hunting_lead"})
        return ParsedTelemetryArtifact(
            adapter="generic_tabular_duckdb",
            source_label=f"duckdb_{insp.detected_container}",
            file_path=str(p),
            file_sha256=file_sha,
            network_zone="internal",
            admiralty_reliability="B",
            record_count=insp.row_count,
            facts=[
                f"Indexed {insp.row_count} rows across {len(insp.columns)} columns in '{p.name}' "
                f"(container={insp.detected_container}, sha256={file_sha[:16]}...)."
            ],
            entities=ents,
            highlights={"columns": [c["name"] for c in insp.columns[:20]], "row_count": insp.row_count},
        )

    def ingest_telemetry_file(
        self,
        *,
        store: DualGraphStore,
        investigation_id: str,
        file_path: str | Path,
        tlp_level: TLPLevel = TLPLevel.AMBER,
        adapter_override: str | None = None,
    ) -> dict[str, Any]:
        """Parse any telemetry dump and persist into Dual-Graph via SidecarInvestigationKernel with SHA-256 receipt."""
        parsed = self.parse_telemetry_file(file_path, adapter_override=adapter_override)
        kernel = SidecarInvestigationKernel(store=store)
        rec_out = kernel.record_evidence(
            investigation_id=investigation_id,
            source_name=parsed.source_label,
            provider_family=parsed.adapter,
            admiralty_reliability=parsed.admiralty_reliability,
            tlp_level=tlp_level,
            network_zone=parsed.network_zone,
            query_ref=f"telemetry://{Path(parsed.file_path).name}#sha256:{parsed.file_sha256[:16]}",
            facts=parsed.facts,
            raw_payload=parsed.to_dict(),
            entities=parsed.entities,
            relationships=parsed.relationships,
            sensitive_tokens=parsed.sensitive_tokens,
        )
        return {
            "adapter": parsed.adapter,
            "file_sha256": parsed.file_sha256,
            "record_count": parsed.record_count,
            "highlights": parsed.highlights,
            "sidecar_receipt": rec_out,
        }
