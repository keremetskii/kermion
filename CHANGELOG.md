# Changelog

All notable changes to **Kermion** are documented in this file. Commit history follows [Conventional Commits](https://www.conventionalcommits.org/).

## [Unreleased]

### Security
- Enforced per-run 64-bit cryptographic nonce quarantine envelopes (`ADR-001`) stripping attacker-forged boundary tags and bidi Unicode (`src/kermion/policy.py`).
- Hardened SSRF protections in Python (`policy.py`, `hygiene.py`) and Go (`go/egress-proxy/`) against NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), IPv4-mapped IPv6 (`::ffff:0:0/96`), CGNAT/Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), RFC 2544 (`198.18.0.0/15`), and `3xx` metadata redirects.
- Added zero-dependency Go 1.22 out-of-process egress proxy sidecar (`go/egress-proxy/`, `CF-021`) with anti-DNS-rebinding `SafeDialContext`, `TLP:RED` network kill-switch, domain allowlist, constant-time auth, and SHA-256 JSONL audit logging.

### Added
- **Offline Self-Verifying ZIP Evidence Bundles (`src/kermion/evidence_bundle.py`):** `kermion bundle-export` and strict in-place `kermion verify-bundle` (zip-bomb, path-traversal, symlink, duplicate-entry, receipt SHA-256, and out-of-band `--sha256` checks).
- **Embedded Offline CTI Knowledge Pack (`src/kermion/knowledge/`):** 52 SHA-256-verified entries across MITRE ATT&CK, MITRE ATLAS, DeepMind Frontier Safety Framework (FSF), and CWE with 0ms offline CLI (`kermion knowledge`) and MCP tool (`knowledge_lookup`).
- **Evidence-Gated RSI Shadow Lessons & Tool-Free Dreamer (`src/kermion/rsi.py`, `src/kermion/dreamer.py`, `docs/RSI.md`):** Receipt-grounded cross-run lessons (`off | shadow | inject`, auto-retiring on retraction) and tool-free candidate-only consolidation (`<= 6` proposals) exposed via CLI and MCP (`dreamer_reflect`).
- **LLM Context Telemetry, Cache-Prefix Split & Async TTL-Cached OSINT (`src/kermion/llm.py`, `src/kermion/egress.py`):** Size-only byte/p50/p90/pro-rata prompt telemetry, KV-cacheable static system prefix split, `NoiseProfile` (`quiet | balanced | aggressive`), TLP-safe SQLite disk TTL cache, and `AsyncConnectorDispatcher`.
- **Enterprise Repo Docs & Visual Showcase:** Minimalist SVG logo (`assets/logo.svg`), real GTIG `ARMORY CASTLE` HTML dossier screenshots (`assets/screenshots/`), `docs/ARCHITECTURE.md` (ADR-001..ADR-006), `SECURITY.md`, `CONTRIBUTING.md`, PR template, and dual Python/Go GitHub Actions CI.

### Earlier Sprints (Sprints 1–7)
- **Sprint 7:** 120-case External Noisy ML Benchmark (`F1=0.9917`, `0%` bypass, `$0.00299` on 2-stage cascade), declarative JSONPath MCP field extraction + `kermion mcp-pin`, PDF/DOCX/HTML/Sandbox & STIX 2.1 ingestion, `--allow-internal-assets` RFC1918 internal-only firewall, Python AST static analyzer in `FakePoCScanner`.
- **Sprint 6:** Confirmed IOC vs. Unverified Hunting Lead segregation + Commercial VPS `/24` guard (`100%` confirmed IP precision on blind GTIG `ARMORY CASTLE` Run #4), ACH tie-breaker & ICD 203 `confidence_cap`, Closed-Loop AI Mitigation Compiler (`CF-075`), Stored XSS & loopback TLP hardening.
- **Sprints 1–5:** Dual-Graph SQLite store & Postgres schema, Planner-Worker Active-SLAM engine, Pivot Hygiene kernel, ACH + Admiralty anti-circular grading, 5-tier Anti-Slop reporting & air-gapped HTML dossier, Built-in MCP Server v2 (Zero-LLM-Key mode), DuckDB/BigQuery multi-million-row AI abuse SQL hunting, Frontier AI Trace Forensics pack.
