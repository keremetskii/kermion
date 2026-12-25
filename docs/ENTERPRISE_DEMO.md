# Kermion v1.0.0 Enterprise Practitioner Demo Walkthrough

This guide walks through an end-to-end **Zero-LLM-Key, 100%-Offline** enterprise CTI & Frontier AI Defense workflow combining Kermion's involuntary MCP proxy, universal telemetry ingestion, IOC decay, UNC clustering, Org Digital Twin RFI triage, CISO/SOC briefs, NIS2 24h redaction, Detection-as-Code PR packaging, Streaming AI Gateway guardrails, and self-verifying ZIP evidence bundles.

---

## 1. Run the 9-Stage Offline Demo in 2 Seconds

```bash
pip install -e ".[dev]"
python examples/enterprise_sidecar_demo.py
```

What the script executes deterministically (no API keys, no outbound network traffic):

| Stage | Subsystem | What You Observe |
| :---: | :--- | :--- |
| **1** | `StdioMCPProxy` (`mcp_proxy.py`) | **Involuntary Bell-LaPadula Block:** A simulated prompt-injected LLM tries to leak a `TLP:AMBER+STRICT` internal victim hostname (`vpn-gw01.acme-corp.internal`) encoded in **Base64** to a commercial NDA `TLP:AMBER` GTIG MCP server and is **blocked at the JSON-RPC transport boundary** (`code -32003`). A clean public-IP query succeeds and a bloated 45 KB JSON response is **compacted by >90%** while archiving the full canonical SHA-256 receipt in SQLite. |
| **2** | `UniversalTelemetryEngine` (`telemetry/universal_ingest.py`) | Auto-detects `zeek_suricata_eve` JSONL, extracts DNS + TLS/JA4 indicators, registers internal `10.44.8.12` under Bell-LaPadula protection, and mints an immutable receipt. |
| **3** | `IOCDecayEngine` (`decay.py`) | Compiles a decay-gated SIEM watchlist and demonstrates **False-Positive Dominance**: a single `false_positive` sighting from `alice@soc` immediately drops `partner-cdn-status.example` to `decay_score = 0.0` (`revoked_fp`). |
| **4** | `UNCClusterManager` + `AliasResolver` (`clusters.py`, `aliases.py`) | Computes Weighted Diamond Overlap across two edge intrusions sharing dedicated C2 + JA4 fingerprint, enforces the Anti-Premature-Conflation Gate, and translates `UNC5221` across Vendor-Babel aliases. |
| **5** | `triage_rfi_against_org` + `generate_dual_audience_briefs` | Matches `Ivanti Connect Secure` (`CVE-2025-0282`, KEV, EPSS 0.94) against the Org Digital Twin CPE inventory (`EXPOSED`, SSVC `Immediate`), then emits a **1-page 0-IOC CISO Brief (`100/100`)** and a **Technical SOC Brief (`100/100`)** from one `[F#]` FactSheet. |
| **6** | `export_sanitized_share_bundle` (`reporting/redactor.py`) | Downgrades `TLP:AMBER -> TLP:GREEN` (`nis2_24h` profile), verifies **0 residual leaks** across 8 encodings (plaintext, defanged, URL, Base64, hex, RFC1918), and issues a SHA-256 Redaction Certificate. |
| **7** | `DetectionPRPackager` (`detections/pr_packager.py`) | Compiles a ready-to-merge Detection-as-Code PR pack (Sigma v2 + SPL/KQL/Lucene + positive/negative unit tests + YARA-X + PEAK Hunt Cards), automatically excluding the revoked FP domain. |
| **8** | `StreamingMisuseDetector` + `AIGatewayPolicyCompiler` | Detects a 4-account Sybil sharding ring (`R5`) inside a sliding window and compiles `ai_gateway_policy.yaml` gated by Track F's 12 blue-team hard negatives (**`0.0%` FPR**). |
| **9** | `export_evidence_bundle_zip` + `verify_evidence_bundle_zip` | Packages reports, STIX 2.1, SHA-256 receipts, and hash-chained audit ledger into one ZIP and verifies every byte in-place with zero disk extraction. |

---

## 2. Connect Your Real Claude Code / Gemini CLI / Cursor Stack in 60 Seconds

```bash
# 1. Scaffold lean 11-tool Sidecar MCP config + involuntary PreToolUse/PostToolUse hooks + starter Org Twin
kermion init --client claude-code --toolset sidecar --tlp-max AMBER

# 2. Wrap any external commercial MCP server (GTIG, Recorded Future, OpenCTI) behind Kermion's involuntary proxy
kermion mcp-proxy \
  --server-name gtig \
  --server-tlp GREEN \
  --db kermion_data/kermion.db \
  -- npx -y @your-org/gtig-mcp-server

# 3. Launch the air-gapped Case Cockpit (supports SQLite WAL or PostgreSQL 16 Team Mode)
kermion serve --db kermion_data/kermion.db
# or for Multi-Analyst PostgreSQL 16 Team Mode:
kermion serve --db postgresql://kermion:kermion@127.0.0.1:5432/kermion
```
