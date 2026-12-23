"""Apache-2.0 Safe Document, HTML & Sandbox Report Ingestion (Zero AGPL Dependencies).

Handles:
- Markdown / plain text (`.md`, `.txt`)
- Word documents (`.docx` via `python-docx`)
- HTML web pages / phishing lures (`.html`/`.htm` via `lxml` + ClickFix & HTML Smuggling detector!)
- Sandbox JSON telemetry (**CAPEv2**, **ANY.RUN**, **Hatching Triage**, **VirusTotal Behavior**)
- PDF threat reports (via Apache-2.0 `pypdfium2` or MIT `pdfplumber` when installed — NEVER AGPL `pymupdf`!)

All ingested content runs through CaMeL-style untrusted quarantine & prompt-injection scanning.
"""

from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

from lxml import html as lxml_html

from ..models import ConnectorResult, EntityType, RelationshipType
from ..policy import SecurityPolicyEngine
from .local_ingest import LocalTextIngestConnector


CLICKFIX_RE = re.compile(
    r"(?:navigator\.clipboard\.writeText|execCommand\(['\"]copy['\"]\))[\s\S]{0,600}(?:powershell|mshta|cmd\.exe|wscript|curl\s)",
    re.I,
)
HTML_SMUGGLING_RE = re.compile(
    r"(?:new\s+Blob\s*\(|URL\.createObjectURL|msSaveOrOpenBlob)[\s\S]{0,600}(?:atob\s*\(|Uint8Array|application/octet-stream)",
    re.I,
)


class DocumentAndSandboxIngestor:
    """Unified, quarantined document/HTML/sandbox parser producing deterministic ConnectorResult."""

    def __init__(self, policy: SecurityPolicyEngine | None = None) -> None:
        self.policy = policy or SecurityPolicyEngine()
        self._text = LocalTextIngestConnector(policy=self.policy)

    def ingest_file(self, path: str | Path) -> ConnectorResult:
        p = Path(path)
        ext = p.suffix.lower()
        if ext == ".json":
            return self.ingest_sandbox_json(json.loads(p.read_text(encoding="utf-8")), source_label=p.name)
        if ext in (".html", ".htm"):
            return self.ingest_html(p.read_text(encoding="utf-8", errors="replace"), source_label=p.name)
        if ext == ".docx":
            import docx

            doc = docx.Document(str(p))
            text = "\n".join(para.text for para in doc.paragraphs if para.text.strip())
            return self._text.parse_text(text, source_label=p.name)
        if ext == ".pdf":
            return self.ingest_pdf(p)
        return self._text.parse_text(p.read_text(encoding="utf-8", errors="replace"), source_label=p.name)

    def ingest_html(self, raw_html: str, source_label: str = "web_page.html") -> ConnectorResult:
        """Extract clean text + detect ClickFix clipboard hijacks & HTML Smuggling payloads."""
        clickfix_hit = bool(CLICKFIX_RE.search(raw_html))
        smuggling_hit = bool(HTML_SMUGGLING_RE.search(raw_html))

        try:
            tree = lxml_html.fromstring(raw_html)
            for bad in tree.xpath("//script|//style|//noscript"):
                bad.drop_tree()
            visible_text = tree.text_content()
        except Exception:
            visible_text = raw_html

        # Parse both visible text and raw script indicators safely under quarantine
        res = self._text.parse_text(visible_text + "\n" + raw_html, source_label=source_label)
        if clickfix_hit:
            res.entities.append((EntityType.ATTACK_PATTERN, "T1204.004", {"detector": "clickfix_clipboard_lure"}))
            res.facts.append(f"LURE DETECTED: ClickFix clipboard-hijack social engineering script found in '{source_label}'.")
        if smuggling_hit:
            res.entities.append((EntityType.ATTACK_PATTERN, "T1027.006", {"detector": "html_smuggling"}))
            res.facts.append(f"LURE DETECTED: HTML Smuggling Blob/Base64 payload reassembly found in '{source_label}'.")
        res.raw_payload["clickfix_detected"] = clickfix_hit
        res.raw_payload["html_smuggling_detected"] = smuggling_hit
        return res

    def ingest_sandbox_json(self, data: dict[str, Any], source_label: str = "sandbox.json") -> ConnectorResult:
        """Normalize CAPEv2, Hatching Triage, ANY.RUN, or VirusTotal Behavior JSON dumps."""
        entities: list[tuple[EntityType, str, dict[str, Any]]] = []
        rels: list[tuple[EntityType, str, RelationshipType, EntityType, str, dict[str, Any]]] = []
        seen: set[tuple[EntityType, str]] = set()

        def add(et: EntityType, val: str, attrs: dict[str, Any] | None = None) -> None:
            key = (et, val.lower())
            if val and key not in seen:
                seen.add(key)
                entities.append((et, val, attrs or {"source": source_label}))

        # Primary sample hash (CAPEv2 `target.file.sha256`, Triage `sample.sha256`, VT `meta.file_info.sha256`)
        sample_sha = (
            data.get("target", {}).get("file", {}).get("sha256")
            or data.get("sample", {}).get("sha256")
            or data.get("sha256")
        )
        if isinstance(sample_sha, str) and len(sample_sha) == 64:
            add(EntityType.SHA256, sample_sha.lower(), {"role": "primary_sample", "sandbox": source_label})

        # CAPEv2 extracted malware configs (`CAPE.configs` or `extracted`)
        configs = data.get("CAPE", {}).get("configs", []) or data.get("extracted", []) or data.get("configs", [])
        for cfg in configs if isinstance(configs, list) else []:
            if not isinstance(cfg, dict):
                continue
            fam = cfg.get("family") or (next(iter(cfg.keys())) if len(cfg) == 1 else None)
            if isinstance(fam, str) and fam not in ("config", "c2", "raw"):
                add(EntityType.MALWARE, fam, {"extracted_by": "sandbox_config"})
                if sample_sha:
                    rels.append((EntityType.SHA256, sample_sha, RelationshipType.ASSOCIATED_WITH, EntityType.MALWARE, fam, {}))

        # Network section (CAPEv2 `network.domains`/`network.hosts`, Triage `network.flows`)
        net = data.get("network", {}) if isinstance(data.get("network"), dict) else {}
        for dom in net.get("domains", []):
            dval = dom.get("domain") if isinstance(dom, dict) else str(dom)
            if dval:
                add(EntityType.DOMAIN, dval, {"role": "sandbox_contacted"})
                if sample_sha:
                    rels.append((EntityType.SHA256, sample_sha, RelationshipType.COMMUNICATES_WITH, EntityType.DOMAIN, dval, {}))
        for host in net.get("hosts", []):
            ival = host.get("ip") if isinstance(host, dict) else str(host)
            if ival:
                add(EntityType.IP, ival, {"role": "sandbox_contacted"})
                if sample_sha:
                    rels.append((EntityType.SHA256, sample_sha, RelationshipType.COMMUNICATES_WITH, EntityType.IP, ival, {}))

        # Also run quarantined full-JSON text extractor to catch embedded Telegram bots, ATT&CK IDs, CVEs, webhooks!
        flat_res = self._text.parse_text(json.dumps(data, ensure_ascii=False), source_label=source_label)
        for et, val, attrs in flat_res.entities:
            add(et, val, attrs)
            if sample_sha and et in (EntityType.TELEGRAM_BOT, EntityType.DISCORD_WEBHOOK):
                rels.append((EntityType.SHA256, sample_sha, RelationshipType.EXFILTRATES_TO, et, val, {}))
            if sample_sha and et == EntityType.ATTACK_PATTERN:
                rels.append((EntityType.SHA256, sample_sha, RelationshipType.USES_TECHNIQUE, et, val, {}))

        facts = [
            f"Sandbox report '{source_label}' normalized: {len(entities)} observable(s), {len(rels)} behavioral link(s)."
        ]
        if flat_res.prompt_injection_hit:
            facts.append(f"SECURITY ALERT: Prompt-injection pattern quarantined inside sandbox report '{source_label}'.")

        return ConnectorResult(
            source_name="sandbox_json_ingest",
            query_ref=f"sandbox://{source_label}",
            raw_payload={
                "source_label": source_label,
                "sample_sha256": sample_sha,
                "entities_count": len(entities),
                "rels_count": len(rels),
            },
            entities=entities,
            relationships=rels,
            facts=facts,
            tainted_untrusted=True,
            prompt_injection_hit=flat_res.prompt_injection_hit,
        )

    def ingest_pdf(self, path: Path) -> ConnectorResult:
        """Apache-2.0 safe PDF reader using `pypdfium2` or `pdfplumber` (never AGPL pymupdf)."""
        text_chunks: list[str] = []
        try:
            import pypdfium2 as pdfium  # type: ignore

            pdf = pdfium.PdfDocument(str(path))
            for page in pdf:
                text_chunks.append(page.get_textpage().get_text_range())
        except ImportError:
            try:
                import pdfplumber  # type: ignore

                with pdfplumber.open(str(path)) as pdf:
                    for page in pdf.pages:
                        text_chunks.append(page.extract_text() or "")
            except ImportError as exc:
                raise RuntimeError(
                    "PDF ingestion requires optional Apache-2.0 extra: `pip install pypdfium2 pdfplumber`."
                ) from exc

        return self._text.parse_text("\n\n".join(text_chunks), source_label=path.name)
