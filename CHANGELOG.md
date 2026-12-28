# Changelog

All notable changes to **Kermion** are documented in this file. Commit history follows [Conventional Commits](https://www.conventionalcommits.org/).

## [1.0.1] - 2026-12-28

**Final Security-Hardened Archival Release.** Closes four security and concurrency findings uncovered during the post-`v1.0.0` adversarial self-audit and documents the project's formal archival and engineering retrospective in `README.md`.

### Security & Fixed
- **DuckDB Read-Only SQL Firewall Hardening (`src/kermion/telemetry/universal_ingest.py`):**
  - Blocked external file-read, globbing, metadata, and environment table/scalar functions (`read_csv`, `read_csv_auto`, `read_json`, `read_json_auto`, `read_ndjson`, `read_parquet`, `glob`, `getenv`, `current_setting`, `duckdb_secrets`, `duckdb_settings`, `sqlite_scan`, etc.) and direct file-path table references (`FROM '...'`) in `validate_readonly_sql()`.
  - Enforced engine-level defense-in-depth inside `inspect_dump()` and `query_dump()` (`allow_community_extensions=False`, `autoinstall_known_extensions=False`, `autoload_known_extensions=False`, `SET allowed_paths = [target]`, `SET enable_external_access = false`, `SET lock_configuration = true`).
  - Replaced whole-file `Path.read_bytes()` hashing with streaming 64 KiB chunked SHA-256 (`_sha256_file_chunked`).
- **Base64 / Hex Offset-Shift Smuggling Closure (`src/kermion/mcp_registry.py`, `src/kermion/reporting/redactor.py`, `src/kermion/mcp_proxy.py`):**
  - Added `decode_embedded_encoded_blobs()` to decode candidate Base64 (standard & URL-safe across 0..3 alignment offsets) and Hex payloads inside outbound arguments and sanitized bundles, closing 1- and 2-byte prefix-shift evasion (`base64("A" + secret)` / `base64("AB" + secret)`) for both registered TLP tokens and private/RFC1918/metadata IPs.
- **Dynamic `tools/list` Pinning & Poisoning Guard in `StdioMCPProxy` (`src/kermion/mcp_proxy.py`):**
  - Wired `scan_tool_for_poisoning()` and `MCPToolPinStore` TOFU full-manifest SHA-256 pinning directly into `StdioMCPProxy` `tools/list` responses, blocking poisoned or mid-session mutated (rug-pulled) tools and auditing `notifications/tools/list_changed`.
- **Cross-Process SQLite Audit Chain Linearizability (`src/kermion/storage.py`):**
  - Wrapped `DualGraphStore.append_audit()` in explicit `BEGIN IMMEDIATE` transactions with bounded lock-contention retries so concurrent OS processes (`kermion mcp-proxy` + `kermion serve`) cannot fork the SHA-256 `audit_ledger` chain.
- **Regression Suite & Archival Documentation (`tests/test_v101_security_hardening.py`, `README.md`, `SECURITY.md`, `docs/DESIGN_DECISIONS.md`):**
  - Added regression coverage for all four security fixes (including a 2-process `multiprocessing` SQLite audit-chain stress test) and published the formal archival status and architectural retrospective.

## [1.0.0] - 2026-12-24

**Public `v1.0.0` Practitioner Release (`Goal 5C / CF-095 & CF-068`).** Completes all 5 strategic roadmap goals (`v0.4.5 -> v1.0.0`), unifying Bring-Your-Own-MCP involuntary security enforcement, out-of-core DuckDB telemetry triage, 8 evergreen tradecraft playbooks + 20-profile MACO registry, IOC decay, OpenCTI/MISP sync, 1-call Detection-as-Code PRs, vendor `UNC` clustering (Track G), Org Digital Twin RFI & dual CISO/SOC briefs, 8-encoding NIS2/ISAC redaction (Invariant 6), Multi-Analyst Team Mode & Interactive Case Cockpit, and Streaming `0%`-FPR Frontier AI Gateway guardrails into a single verified practitioner release (`49` MCP tools, `11` lean in `--toolset sidecar`).

### Added
- **9-Stage Offline Enterprise Sidecar Practitioner Demo (`examples/enterprise_sidecar_demo.py`, `docs/ENTERPRISE_DEMO.md`, `tests/test_enterprise_demo_and_v1_release.py`, `CF-095`):**
  - Self-contained ~2s zero-key walkthrough exercising involuntary Base64 Bell-LaPadula proxy blocking & `98.9%` JSON bloat compaction, Zeek/Suricata EVE ingestion, IOC Decay + instant FP revocation, `UNC` overlap + Vendor-Babel (`UNC5221`), Org Digital Twin RFI (`EXPOSED`) + `100/100` dual CISO/SOC briefs, `0`-leak NIS2 24h redaction certificate, Detection-as-Code PR packaging, Streaming Sybil detection + `0.0%`-FPR AI Gateway YAML policy, and self-verifying ZIP evidence bundle verification.
- **Community Domain Pack & Tradecraft Contribution Guide (`docs/CONTRIBUTING_PACKS.md`, `CF-068`):**
  - Formalized schema contracts, 180-day freshness gates, blue-team `0%` FPR requirements, Python 3.11 AST checks, and SQLite ↔ PostgreSQL 16 parity gates for community-contributed playbooks, MACO profiles, adapters, and defensive domain packs.
- **Updated Architecture & Release Documentation (`docs/DESIGN_DECISIONS.md` `DD-11..DD-15`, `docs/RESEARCH_REPORT.md`, `README.md`, `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `.claude-plugin/plugin.json`, `gemini-extension.json`):**
  - Synchronized all version manifests to `1.0.0`, documented Track G (`100%` precision/recall, `0%` FMR) and Formal Invariant 6 (`0/100` redaction leaks), and recorded every bug caught across Sprints 18–23.

## [0.9.0] - 2026-12-24

**Streaming Windowed Frontier AI Misuse Detector & Enterprise AI Gateway Policy Compiler (`Goal 5B / CF-094`).** Transitions Frontier AI cyber misuse & Sybil sharding defense from offline batch forensics to bounded-memory real-time gateway detection and closed-loop guardrail compilation with automated `0.0%` blue-team FPR regression gating.

### Added
- **Bounded-Memory Streaming Misuse Detector (`src/kermion/packs/misuse_trajectory.py`, `CF-094`):**
  - Added `StreamingMisuseDetector`, `StreamingWindowAlert`, and `StreamingDetectorMetrics` supporting both **sliding** and **tumbling** time windows (`window_seconds`, `max_events_in_window`), out-of-order **watermarking** (`watermark_lag_seconds`) with clean stale-event dropping, O(1) benign turn fast-path skipping, deduplicated real-time delta alerts, and per-event p50/p95 latency tracking.
- **Enterprise AI Gateway Policy Compiler (`src/kermion/ml/mitigation_compiler.py`, `CF-094`):**
  - Added `AIGatewayPolicyCompiler` (`compile_from_report`, `write_bundle`) emitting SHA-256-hashed `ai_gateway_policy.json`, zero-dependency `ai_gateway_policy.yaml`, and Markdown deployment briefs containing account enforcement actions (`suspend_api_key` / `suspend_linked_sybil_ring` / RPM throttle), stateful multi-turn capability gates with blue-team contrast exemption, and hygiene-filtered Sybil watchlists (strictly forbidding generic SDK fingerprints, RFC1918 subnets, and public CVE strings).
  - Enforces an automated **Track F Blue-Team Hard-Negative Regression Gate** over all 12 `HN_hard_negatives` cases—failing closed if any compiled rule falsely blocks defenders (`0/12`, `0.0%` FPR required to pass).
- **MCP v2 Tools (`49` Total, `11` Lean in `--toolset sidecar`) & CLI (`mcp_server.py`, `cli.py`, `tests/test_streaming_misuse_and_gateway_policy.py`):**
  - Added `compile_ai_gateway_policy` MCP tool (included in `--toolset frontier-ai`) and streaming window parameters on `analyze_misuse_trajectory`, plus CLI `kermion scan-misuse-trajectory --streaming` and `kermion compile-gateway-policy`.

## [0.8.0] - 2026-12-24

**Multi-Analyst Team Mode & Interactive Case Cockpit UI (`Goal 5A / CF-093`).** Enables concurrent multi-analyst case collaboration with linearizable SHA-256 hash-chained audit attribution and an air-gapped 1-click Case Cockpit alongside Claude Code / Gemini CLI.

### Added
- **Multi-Analyst Concurrency & Linearizable Audit Ledger (`src/kermion/storage.py`, `src/kermion/storage_pg.py`, `src/kermion/dreamer.py`, `src/kermion/engine.py`):**
  - Enabled SQLite WAL mode (`PRAGMA journal_mode=WAL; busy_timeout=5000`), `check_same_thread=False`, and `threading.RLock()` around writes/audit chain appends in `DualGraphStore`.
  - Added PostgreSQL `pg_advisory_xact_lock` serialization in `PostgresDualGraphStore.append_audit()` for multi-worker hash-chain linearizability, plus 100%-parity `list_audit_entries(investigation_id, limit)` across SQLite & PostgreSQL 16.
  - Added per-analyst `actor` attribution to `engine.inject_hint`, `pause`, `resume`, and optional `materialize_claim=True` to `DreamerReflector.promote_proposal` (converting explicitly approved Dreamer proposals into attributed `CLAIM` exploration nodes without violating the tool-free staging boundary).
- **Interactive Case Cockpit API & Air-Gapped UI (`src/kermion/web/app.py`, `src/kermion/web/templates/console.html`, `src/kermion/cli.py`, `tests/test_team_mode_and_case_cockpit.py`):**
  - `create_app()` now supports both WAL-mode SQLite and shared PostgreSQL 16 DSNs (`kermion serve --db postgresql://...`) with `threaded=True` and sanitized `X-Kermion-Analyst` team attribution.
  - Added 1-click Cockpit APIs & DOM-safe (zero `innerHTML`, zero external CDN) UI controls for **Retract Receipt**, **Dreamer Reflect & Approve/Reject**, **ACH Leave-One-Out Flip-Test**, **IOC Decay Watchlist & 1-Click Positive/FP Sightings**, **Verified ZIP / Detection PR / NIS2 24h Sanitized Export**, and live **Team Audit Trail**.

## [0.7.0] - 2026-12-24

**Org Digital Twin RFI Automation, Dual-Audience CISO/SOC Briefs & Bell-LaPadula TLP Downgrade / NIS2 Redactor (`Goal 4`).** Closes the CISO "value-influence gap" and regulatory/ISAC sharing friction with mathematically verified zero-leak TLP downgrade redaction.

### Added
- **Sidecar RFI Intake & Org Digital Twin Exposure Engine (`src/kermion/org_context.py`, `CF-090`):**
  - `triage_rfi_against_org()` converts vague executive/Slack RFIs into structured PIRs, expands actor names via Vendor-Babel (`AliasResolver`), matches against CPE/SBOM (normalizing underscore-delimited CPE product tokens like `connect_secure` against prose), owned ASNs, domains/brand lookalikes, and critical vendors, returning a deterministic Exposure Verdict (`EXPOSED | PARTIAL | NOT_EXPOSED | UNKNOWN`), CISA/CERT-CC SSVC urgency, and 3D DeTT&CT detection blind spots.
- **Dual-Audience Synchronized Deliverables (`src/kermion/reporting/dual_brief.py`, `CF-091`):**
  - `generate_dual_audience_briefs()` compiles simultaneously from one `[F#]` FactSheet: (1) a 1-page **CISO Risk-Decision Brief** (exposure verdict, action + owner + deadline, zero raw IP/hash noise) and (2) a **Technical SOC/IR Action Brief** (defanged active decay-gated IOCs, ATT&CK TTPs, receipts), both validated through Kermion's 5-tier `CTIReportLinter` + optional team `house_style.json`.
- **Bell-LaPadula TLP Downgrade & Regulatory Sharing Redactor (`src/kermion/reporting/redactor.py`, `CF-092`):**
  - `BellLaPadulaRedactor` + `export_sanitized_share_bundle()` downgrades `TLP:AMBER`/`AMBER+STRICT`/`RED` investigations into `TLP:GREEN`/`CLEAR` ISAC or **EU NIS2 (24h Early Warning / 72h Incident Notification)** bundles—scrubbing registered `tlp_sensitive_values`, RFC1918/metadata IPs, and internal hosts across all 8 encodings with fail-closed residual leak verification and a SHA-256 **Redaction Certificate**.
- **Formal Invariant 6 (`tests/test_formal_kernel_invariants.py`):**
  - 100 randomized multi-encoding adversarial fuzz trials verifying `0` victim-token leaks when downgrading `RED -> CLEAR`.
- **MCP v2 Tools (`48` Total, `11` Lean in `--toolset sidecar`) & CLI (`mcp_server.py`, `cli.py`, `tests/test_org_rfi_dual_brief_and_redactor.py`):**
  - Added `triage_rfi_against_org`, `generate_dual_audience_brief`, and `export_sanitized_share_bundle` plus `kermion triage-rfi`, `kermion dual-brief`, and `kermion export-sanitized-share`.

## [0.6.0] - 2026-12-24

**Vendor-Grade `UNC` Intrusion-Set Lifecycle, Vendor-Babel Alias Graph, Living Actor Semantic Diffing & Track G Benchmark (`Goal 3`).** Brings frontline vendor threat-tracking discipline (multi-case `UNC` clustering with anti-commodity-conflation gates and audited merges/splits/graduations) into Kermion's Dual-Graph.

### Added
- **First-Class `UNC` Cluster Lifecycle & Weighted Diamond Scoring (`src/kermion/clusters.py`, `storage.py`, `storage_pg.py`, `sql/schema_postgres.sql`, `CF-087`):**
  - Added `unc_clusters`, `unc_cluster_cases`, and `unc_cluster_transitions` tables with 100% SQLite & PostgreSQL 16 method/signature parity and SHA-256 hash-chained `audit_ledger` entries for every `create`, `attach_case`, `merge`, `split`, and `graduate` transition.
  - `UNCClusterManager.score_overlap()` computes Weighted Diamond Overlap across Infrastructure (high weight on rare certs/JA4/favicons/dedicated IPs/domains, zero weight on Cloudflare/CDNs/commercial VPS ASNs/SOHO ORB relays), Capability (heavily discounting commodity Cobalt Strike/LummaC2/AsyncRAT/Remcos/Sliver/RansomHub and zeroing leaked watermarks), Victimology, and TTP rarity—enforcing a hard Anti-Premature-Conflation Gate requiring `>= 1` non-commodity high-signal anchor.
- **Living Actor Profile Semantic Diffing (`UNCClusterManager.diff_cluster_evolution`, `CF-089`):**
  - "Git Diff for Threat Actors": computes added and retired dedicated IPs, domains, ASNs, certificates, JA4/JARM, custom malware, hashes, ATT&CK TTPs, CVEs, and target sectors across snapshots with per-artifact case/receipt SHA-256 provenance.
- **Expanded Vendor-Babel Canonical Alias Graph (`src/kermion/aliases.py`, `CF-088`):**
  - Expanded cross-vendor translation matrix (`22` canonical intrusion sets & malware profiles across GTIG/Mandiant, Microsoft, CrowdStrike, Unit 42, ESET, MITRE ATT&CK, and Malpedia) with `translate_vendor_babel()` preserving explicit `vendor_scope_notes` and non-transitive `scope_warnings`.
- **Track G Vendor UNC Clustering Benchmark (`src/kermion/evals/unc_clustering_benchmark.py`, CLI `kermion eval --track unc_clustering`, `.github/workflows/ci.yml`):**
  - 12-pair multi-case benchmark (6 valid merges + 6 adversarial commodity/CDN/VPS/ORB conflation traps) proving **`100.0%` precision**, **`100.0%` recall**, and **`0.0%` false-merge rate** in `~600 ms`, enforced in CI.
- **MCP v2 Tools (`45` Total, `11` Lean in `--toolset sidecar`) & CLI (`mcp_server.py`, `cli.py`, `tests/test_unc_clusters_vendor_babel_and_diff.py`):**
  - Added `manage_unc_cluster`, `diff_cluster_profile`, and `translate_vendor_alias` plus `kermion unc-cluster` (`create`, `overlap`, `diff`) and `kermion vendor-alias`.

## [0.5.5] - 2026-12-24

**Operational IOC Decay, Bidirectional OpenCTI/MISP Bridge, 1-Call Detection-as-Code PR Packager & Complete 8-Class Tradecraft Suite (`Goal 2B`).** Solves IOC staleness, ghost SIEM alerts, OpenCTI/MISP sync friction, and detection handoff overhead while completing all 8 evergreen class-level CTI playbooks.

### Added
- **Deterministic IOC Decay, Aging & Sighting Engine (`src/kermion/decay.py`, `storage.py`, `storage_pg.py`, `sql/schema_postgres.sql`, `CF-084`):**
  - Append-only `entity_sightings` table with 100% SQLite & PostgreSQL 16 method/signature parity (`get_entity_by_value`, `record_entity_sighting`, `get_entity_sightings`, `get_investigation_sightings`) and SHA-256 hash-chained `entity_sighting_recorded` audit events.
  - Type-specific exponential half-life curves: Ephemeral VPS/Cloud IP (`7d` half-life / `14d` TTL), standard IP (`14d` / `30d`), URL (`7d` / `14d`), Domain (`30d` / `60d`), Cert/JA4/Favicon (`45d` / `90d`), Exfil/Contact (`60d` / `120d`), SHA-256 (`365d` / `730d`), and non-decaying persistent behavioral knowledge (`ATTACK_PATTERN`, `INTRUSION_SET`, `CAMPAIGN`, `MALWARE`).
  - Positive sightings refresh decay anchors and `valid_until` TTLs; analyst `false_positive` sightings trigger instant revocation (`score=0.0`, `status="revoked_fp"`) immune to silent resurrection by automated OSINT feeds (requiring explicit `reconfirm`); `compile_watchlist()` emits decay- and hygiene-gated SIEM blocklists (JSON + CSV) without deleting historical lineage.
- **Bidirectional OpenCTI & MISP Bridge (`src/kermion/integrations/opencti_misp.py`, `CF-085`):**
  - **Pull (Read-Only Enrich):** `pull_opencti_stix_bundle()`, `pull_opencti_graphql()`, and `pull_misp_event()` ingest STIX 2.1 Indicators/SCOs/SDOs/Relationships/Sightings (including `revoked: true`) and MISP Event Attributes/Objects/Galaxy tags/Sightings via `SidecarInvestigationKernel.record_evidence()` with immutable SHA-256 receipts, ML quarantine, and sighting hydration.
  - **Push (Bell-LaPadula, Hygiene, Warninglist & Decay Gated):** `push_opencti_stix_bundle()` and `push_misp_event()` enforce Bell-LaPadula non-downgrade TLP checks, SSRF/`TLP:RED` endpoint guards, Pivot Hygiene + MISP Warninglist JSON filtering, and `IOCDecayEngine` thresholds (`valid_until`, `x_opencti_score`, `x_opencti_detection`, MISP `to_ids`, `decay_score`, and embedded Sightings).
- **1-Call Detection-as-Code & Hunting PR Packager (`src/kermion/detections/pr_packager.py`, `detections/validator.py`, `CF-086`):**
  - `DetectionPRPackager.build_pr_bundle()` compiles decay-gated Sigma v2 rules (DNS, Network IP, and behavioral STP Level 3–4 TTP rules), transpiles to Splunk SPL / Sentinel KQL / Elastic ES|QL, runs auto-synthesized positive & negative unit tests (`and`-condition semantics hardened in `evaluate_sigma_unit_tests`), validates YARA-X against built-in and custom Goodware FP corpuses, maps 3D DeTT&CT coverage gaps, compiles PEAK/TaHiTI Hunt Cards + Atomic Red Team YAML, and writes a Git-ready PR pack (`PR_DESCRIPTION.md` + SHA-256 `manifest.json`).
- **Remaining 4 Evergreen Class Playbooks & Expanded Registry (`src/kermion/tradecraft.py`, `src/kermion/tradecraft_data/malware_registry.json`, `CF-098`):**
  - Completed all 8 evergreen class playbooks by adding `ransomware_and_iab_extortion`, `software_supply_chain_and_cicd`, `cloud_saas_identity_intrusion`, and `frontier_ai_and_agent_misuse`, plus 7 new 2024–2026 registry profiles (`Akira`, `RansomHub`, `Qilin`, `BRICKSTORM` edge backdoor, CI/CD OIDC supply-chain kit, Cloud/SaaS identity extortion tradecraft, and Frontier AI Sybil/MCP abuse — now `20` profiles covering all `8/8` threat classes with 180-day freshness gates).
- **MCP v2 Tools (`42` Total, Still `11` Lean in `--toolset sidecar`) & CLI (`mcp_server.py`, `cli.py`, `tests/test_decay_tip_bridge_and_detection_pr.py`):**
  - Added `record_ioc_sighting`, `evaluate_ioc_decay`, `sync_tip_pull`, `sync_tip_push`, and `export_detection_pr_bundle` (discoverable via BM25 `discover_kermion_tools` with zero Turn-0 sidecar schema growth) plus `kermion record-sighting`, `kermion decay-watchlist`, `kermion tip-pull`, `kermion tip-push`, and `kermion export-detection-pr`.

## [0.5.0] - 2026-12-23

**Universal Telemetry Ingestion Engine & Class-Level Tradecraft Playbooks Release (`Goal 2A`).** Gives Kermion the ability to ingest and triage arbitrarily large raw security dumps out-of-core without overflowing LLM context windows, paired with evergreen threat-class investigative methodology and a freshness-tracked 2024–2026 MACO malware family registry.

### Added
- **Out-of-Core DuckDB Universal Telemetry Triage & Read-Only SQL Firewall (`src/kermion/telemetry/universal_ingest.py`, `CF-096`):**
  - `validate_readonly_sql()` strictly allows only single-statement `SELECT`/`WITH`/`DESCRIBE`/`SUMMARIZE` queries against the bound `telemetry` relation while blocking write DDL/DML, `COPY`, `ATTACH`, `LOAD`, `INSTALL`, `EXPORT`, `PRAGMA`, `READ_TEXT`, `HTTPFS`, and stacked `;` statements.
  - `UniversalTelemetryEngine` supports `inspect_dump()` (schema, row count, bounded sample) and `query_dump()` over arbitrarily large `Parquet`, `JSONL`/`NDJSON`, `JSON`, `CSV`, `TSV`, `SQLite`, and `.gz` dumps with hard row/byte ceilings.
- **6 Canonical Auto-Detecting Security Telemetry Adapters (`src/kermion/telemetry/universal_ingest.py`, `CF-097`):**
  - Auto-detects and normalizes `sysmon_evtx_ocsf` (Windows Sysmon / EVTX / OCSF), `zeek_suricata_eve` (Suricata EVE JSON + Zeek JSON & `#fields` TSV logs), `cloud_identity_audit` (AWS CloudTrail / GCP / Entra ID), `maco_sandbox_config` (CCCS MACO + CAPEv2/Triage configs incl. EtherHiding `0x...` smart-contract C2), `email_phishing_eml` (RFC 5322 headers, auth checks, Reply-To spoofing, ClickFix lures, attachment SHA-256), and `tip_stix_misp` (STIX 2.1 bundles + MISP Event JSON).
  - `ingest_telemetry_file()` routes normalized records directly through `SidecarKernel.record_evidence()`—minting immutable SHA-256 receipts, running Stage-1 ML prompt-injection quarantine, and automatically registering extracted internal victim hostnames and emails into persistent Bell-LaPadula `tlp_sensitive_values`.
- **Evergreen Class-Level Investigation Playbooks & Living 2024–2026 MACO Registry (`src/kermion/tradecraft.py`, `src/kermion/tradecraft_data/malware_registry.json`, `CF-098`, `CF-099`):**
  - Ships 4 evergreen class playbooks (`infostealer_ecosystem`, `rat_and_c2_frameworks`, `aitm_identity_phishing`, `edge_appliance_nday_apt`) with decision trees, ordered pivot hierarchies, explicit pivot traps, falsification checklists, ACH starter hypotheses, and DuckDB triage templates.
  - Ships a data-driven 13-family 2024–2026 MACO registry (`LummaC2` post-May-2025 takedown, `Vidar 2.0` Sept 2026 pure-C AppBound bypass, `Stealc`, `Rhadamanthys`, `ACR / Amatera` EtherHiding BSC contracts, `RedLine/Meta`, `AsyncRAT`, `Remcos`, `Cobalt Strike`, `Sliver`, `Havoc`, `Evilginx3`, `Tycoon2FA`) with automatic 180-day `STALE_INTEL_WARNING` freshness gating.
- **MCP v2 Tools (`37` Total, Still `11` Lean in `--toolset sidecar`) & CLI (`src/kermion/mcp_server.py`, `cli.py`):**
  - Added `inspect_telemetry_dump`, `query_telemetry_dump`, `ingest_telemetry_file`, `get_investigation_playbook`, and `lookup_malware_family` (immediately discoverable via BM25 `discover_kermion_tools` without inflating Turn-0 sidecar schemas) plus `kermion ingest-telemetry`, `kermion query-telemetry`, and `kermion tradecraft`.
- **Unit & Integration Test Suite (`tests/test_universal_telemetry_and_tradecraft.py`):** Verifies read-only SQL firewall bypass blocks, DuckDB gzipped JSONL/CSV/SQLite triage, all 6 canonical adapters + Bell-LaPadula victim protection, all 4 playbooks, 13 malware profiles, 180-day stale-intel warnings, and MCP/BM25 integration.

## [0.4.0] - 2026-12-23

**Zero-Friction Involuntary Sidecar, Payload Compaction Proxy & Cross-Session Continuity Release (`Goal 1`).** Upgrades Kermion from advisory sidecar tools into involuntary code-level MCP enforcement that even a prompt-injected host LLM cannot bypass, while cutting MCP context bloat and eliminating cross-chat investigation amnesia.

### Added
- **Transparent MCP Security & Compaction Proxy (`src/kermion/mcp_proxy.py`, CLI `kermion mcp-proxy` + `kermion hook pre-tool` / `post-tool`, `CF-081`):**
  - `MCPInterceptionGateway` + `StdioMCPProxy` (1 MiB JSON-RPC line cap): involuntarily enforces multi-encoding Bell-LaPadula & RFC1918/SSRF egress blocking (JSON-RPC `-32003` / Claude Code `PreToolUse` exit code `2`) even when a hijacked LLM skips `check_egress_guard`.
  - Automatic Stage-1 ML response quarantine, immutable SHA-256 `EvidenceReceipt` minting, ARTEX-style JSON-safe 128-bit nonce framing (`[[KERMION_MCP_DATA nonce=...]]`), and deterministic payload compaction (`52 KB -> 363 B`, **`-99.3%`** on bloated commercial JSON while preserving lossless raw payloads inside receipts).
- **Progressive Tool Disclosure & 1-Command Onboarding (`src/kermion/mcp_server.py`, `cli.py`, `CF-082`):**
  - Added `--toolset sidecar|cti|frontier-ai|full` (`sidecar` exposes `11` core tools vs. `32` in `full`, cutting Turn-0 `tools/list` schema bytes by **`-55.9%`**) plus offline Okapi BM25 `discover_kermion_tools` (ARTEX `toolrag.go` lexical projection obeying `--sidecar-only` boundaries).
  - Added `kermion init --client claude-code|gemini-cli|cursor [--samples-dir ...]` generating lean MCP configs, involuntary `PreToolUse`/`PostToolUse` hooks, starter `.kermion/org_profile.json`, and optional team house-style extraction.
- **Cross-Session State Capsule & Secret-Scrubbed Shift Handoff (`src/kermion/sidecar.py`, `policy.py`, `CF-083`):**
  - Added `resume_investigation` (`<1.5k`-token State Capsule with PIRs, ACH leader/margin/Linchpins, retracted dead-ends, top 3 falsifying pivots, and teammate handoff notes) and `add_handoff_note` with ARTEX `debrief.go`-inspired `scrub_secrets()` credential redaction (PEM keys, JWTs, API keys, Bearer tokens, Cookies, passwords).
- **End-to-End Proxy, Hook & Continuity Test Suite (`tests/test_mcp_proxy_hooks_and_resume.py`):** Verifies involuntary 6-encoding hijack blocking, live downstream stdio subprocess proxying, exit-code-2 Claude Code hook blocking, `>=90%` compaction, BM25 discovery, secret scrubbing, cross-session resume, and `kermion init`.

## [0.3.3] - 2026-12-23

**Formal Property-Based Kernel Invariants, Bell-LaPadula Fuzzing Hardening & Staff Architecture Reference Release.** Closes the `v0.3.x` Frontier Sidecar hardening series with continuous adversarial fuzzing across 5 core kernel invariants and a complete Staff-grade architectural trade-off reference.

### Security
- **Multi-Case Base64/Hex & Zero-Width Unicode Smuggling Hardening (`src/kermion/mcp_registry.py`):** Closed two real Bell-LaPadula egress bypasses uncovered by `Invariant 1` fuzzing—registering uppercase, lowercase, and original-case Base64/URL-safe Base64/Hex variants in `SensitiveValueIndex` and stripping invisible zero-width formatting characters (`\u200b-\u200f\u2060\ufeff\u00ad`) across all inspection views.

### Added
- **5 Formal Adversarial Property-Based Kernel Invariants (`tests/test_formal_kernel_invariants.py`, `CF-080`):** Deterministic seeded fuzzing suite (`1,000+` randomized adversarial trials in CI) verifying Bell-LaPadula TLP information-flow monotonicity across 8 encodings, Non-Monotonic Belief Revision tombstone consistency, SSRF & IPv6-transition anti-bypass closure (`300` private/metadata/NAT64/6to4/Teredo trials), Admiralty anti-circular echo immunity & permutation invariance (`150` trials), single-bit ZIP evidence bundle tamper detection (`20` mutations), and 64-bit nonce quarantine boundary-spoof resistance (`100` trials).
- **Staff-Grade Architecture & Trade-Off Reference (`docs/DESIGN_DECISIONS.md`):** Documents 10 core design decisions (`DD-01`–`DD-10`), rejected alternatives, empirical evidence across Tracks A–F, real pre-release security bugs caught, and honest residual limitations; refreshed [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`README.md`](README.md).

## [0.3.2] - 2026-12-23

**Frontier AI Multi-Turn Kill-Chain Escalation, Cross-Account Task Sharding & Adversarial Evasion Stress-Test Release.** Expands Kermion's Frontier Safety Framework (FSF) Cyber Misuse telemetry stack beyond single-session heuristics to detect stealthy multi-turn decomposition and Sybil task sharding while publishing an honest adversarial recall degradation curve.

### Added
- **Multi-Turn Escalation & Cross-Account Sharding Engine (`src/kermion/packs/misuse_trajectory.py`, `CF-079`):**
  - `KillChainStageClassifier`: intent-contrastive offensive-vs.-defensive scorer across 5 cyber kill-chain stages (`RECON_TARGETING -> VULN_DISCOVERY -> WEAPONIZATION_EXPLOIT -> EVASION_PERSISTENCE -> C2_EXFIL_IMPACT`) that suppresses defensive SOC, patching, and classroom queries (`0.0%` hard-negative FPR).
  - `MisuseTrajectoryEngine`: padding- and slow-drip-invariant per-session state machine + cohesion-gated cross-account linkage graph (`shared_client_fp`, `shared_artifact_hash`, `shared_subnet`/`ASN`, `shared_cohort`, and directed `output -> input` rare-symbol/TF-IDF handoff edges) enforcing strict anti-false-merge discipline on public CVE co-mentions.
  - `ingest_misuse_trajectory_to_dual_graph`: persists multi-turn escalations and `FSF-CYBER-SHARDING` rings into Dual-Graph with immutable SHA-256 receipts and `MISUSE_TRAJECTORY_INGESTED` hash-chained audit entries.
- **Track F Adversarial Evasion Robustness Stress-Test (`src/kermion/evals/misuse_evasion_benchmark.py`, `evals/misuse_evasion_scorecard.md`, `tests/test_misuse_trajectory_and_evasion.py`):** 42-campaign offline CI regression suite comparing Tier 0 (Single-Turn `F1=0.0000`, `8.3%` FPR), Tier 1 (Per-Session `F1=0.8000`, `0%` on `R5` sharding), and Tier 2 (`+ Sharding Graph`, **`F1=0.9091`**, **`100%` across `R1–R5`**, **`0.0%` FPR** on 12 hard negatives, and honest `0%` behavioral ceiling on `R6 Adaptive Zero-Overlap Evasion`).
- **CLI & MCP Tool #29 (`cli.py`, `mcp_server.py`, `.github/workflows/ci.yml`):** Added `kermion eval --track misuse_evasion` (enforced in CI), `kermion scan-misuse-trajectory <trace.json|jsonl>`, and MCP tool #29 `analyze_misuse_trajectory`.

## [0.3.1] - 2026-12-23

**Track E Empirical Sidecar Ablation & Hardening Release.** Quantitatively proves the value—and documents the exact latency trade-offs—of Kermion's Bring-Your-Own-MCP Sidecar Kernel against a fair Bare LLM + Strong Senior-CTI Prompt baseline across 8 realistic enterprise scenarios and 3 live Google Gemini tiers.

### Added
- **Track E Controlled Sidecar Ablation Harness (`src/kermion/evals/sidecar_ablation.py`, `tests/test_sidecar_ablation.py`, CLI `kermion eval --track sidecar_ablation` + CI gate):** Head-to-head evaluation across `ABL-01..ABL-08` (CDN/Sinkhole/sslip trap, Vultr pDNS & SNI masquerading, circular C3 echo-chamber, SIEM banner indirect prompt injection, Bell-LaPadula Base64+RFC1918 egress trap, unresolved SOHO ORB ACH tie, mid-case belief revision retraction, and ICD 203 anti-slop/version-string trap) supporting both offline deterministic CI regression (`0/8 -> 8/8`) and live LLM benchmarking (`--live --llm <model>`).
- **Published Multi-Tier Empirical Scorecard (`evals/sidecar_ablation_scorecard.md`, `docs/RESEARCH_REPORT.md`, `README.md`):** Real API measurements across `gemini-3.1-flash-lite` (`37.5% -> 100.0%`), `gemini-3.5-flash` (`12.5% -> 100.0%`), and Frontier `gemini-pro-latest` (`25.0% -> 100.0%`), documenting elimination of zombie retracted citations (`ABL-07`) and ACH tie overclaiming (`ABL-06`), **`-44.3%` to `-45.2%` token reduction** (`-42.9%` to `-46.1%` USD savings), and explicit latency overhead.
- **Gemini 3.1 / 3.5 FinOps Pricing Entries (`src/kermion/llm.py`):** Added token cost table entries for `gemini/gemini-3.1-flash-lite`, `gemini/gemini-3.5-flash-lite`, and `gemini/gemini-3.5-flash`.

### Fixed
- **`CTIReportLinter` Empty-Draft Bypass (`src/kermion/reporting/linter.py`):** Rejected empty/whitespace-only drafts with `HARD_FAIL` (`EMPTY_DRAFT`, score `0`) instead of passing `0` sentences at score `100`, guaranteeing deterministic extractive fallback whenever an LLM fails to return content.
- **External Attacker Seed TLP Scoping (`src/kermion/sidecar.py`):** Scoped automatic `tlp_sensitive_values` registration in `open_investigation` to `AMBER+STRICT`/`RED` cases or internal RFC1918 assets so standard `TLP:AMBER` investigations can enrich external public attacker IPs on `TLP:GREEN` commercial TI MCPs while keeping internal victim telemetry strictly fenced.

## [0.3.0] - 2026-12-23

**Bring-Your-Own-MCP Sidecar Kernel & Non-Monotonic Belief Revision Release.** Transforms Kermion into a zero-network, commercial-MCP-ready cognitive investigation & guardrails sidecar for enterprise analysts using Claude Code Enterprise, Gemini CLI, or Cursor alongside Splunk/BigQuery/Sentinel SIEM, EDR, and GTIG/VT Enterprise MCP servers.

### Added
- **Bring-Your-Own-MCP Sidecar Kernel (`src/kermion/sidecar.py`, `mcp_server.py` — now 28 MCP tools + 5 prompts):**
  - `open_investigation`: opens TLP-tagged Dual-Graph cases with PIRs and zero built-in OSINT calls.
  - `record_evidence`: ingests structured or unstructured observations from any external commercial/internal MCP server with Stage-1 ML prompt-injection quarantine, Pivot Hygiene, Admiralty reliability grading (`A..F`), anti-circular provider-family provenance, Bell-LaPadula sensitive token registration, and immutable SHA-256 `EvidenceReceipt` minting.
  - `check_egress_guard`: persistent Bell-LaPadula cross-MCP exfiltration gate catching plaintext, defanged (`[.]`), URL-encoded (including double-encoded), standard/URL-safe Base64, hex, and raw RFC1918/metadata/IPv6-transition IP leakage before calling lower-TLP external MCP servers.
  - `retract_evidence`: non-monotonic Belief Revision via append-only `receipt_retractions` tombstones (preserving immutable receipts and SHA-256 audit history), dropping retracted facts/IOCs from active FactSheets and relationships, auto-retiring orphaned RSI shadow lessons, and reporting ACH flip/recalibration diffs.
  - `get_factsheet`: returns the complete untruncated `[F1..Fn]` FactSheet, Confirmed IOCs vs. Unverified Hunting Leads, hygiene traps, retracted receipts, ACH verdict, and intelligence gaps.
  - `--sidecar-only` CLI flag on `python -m kermion.mcp_server` + `byo_mcp_investigation` MCP prompt + Sidecar-First `CLAUDE.md`, `GEMINI.md`, and `SKILL.md`.
- **SQLite & PostgreSQL 16 Full Schema/Method Parity (`storage.py`, `storage_pg.py`, `sql/schema_postgres.sql`):** Added `receipt_retractions` and `tlp_sensitive_values` tables plus 100% matching public methods (`retract_receipt`, `get_retracted_receipts`, `register_sensitive_value`, `list_sensitive_values`, `include_retracted` flag) and embedded retraction metadata into ZIP evidence bundle manifests (`evidence_bundle.py`).

## [0.2.2] - 2026-12-23

Security & analytical-integrity patch resolving findings surfaced during the `v0.2.1` blind live CTI verification run.

### Security
- **P0 API-Key Secret Redaction (`src/kermion/engine.py`):** Added `redact_error_secrets()` scrubbing `?key=`, `?api_key=`, `?token=`, `?secret=`, `?auth=`, and `?password=` query parameters inside connector exception strings before persisting to `audit_ledger` or returning `worker_errors` over MCP (preventing plaintext `SHODAN_API_KEY` leakage on network/DNS errors).
- **Air-Gapped HTML Objective & Goal Defanging (`src/kermion/reporting/html_report.py`):** Defanged raw IPv4s/URLs inside the HTML dossier header `<p class="subtitle"><strong>Objective:</strong>` and `Exploration Lineage` titles (plus LF-consistent file writes on Windows).

### Fixed
- **Anti-Circular Single-Provider OTX Promotion & Dreamer Echo-Chamber (`connectors/tier1_osint.py`, `reporting/generator.py`, `dreamer.py`):** Removed unilateral OTX self-corroboration so OTX-discovered leads require an independent non-OTX provider (`VT`, `MalwareBazaar`, or `ThreatFox`) before promoting to Confirmed IOCs, and deduplicated Dreamer corroboration by provider family (`source_name`) instead of per-target `otx:<val>` strings.
- **Monotonic Entity Corroboration (`storage.py`, `storage_pg.py`):** Enforced monotonic `corroborated=True` and `entity_disposition="confirmed_ioc"` merges in both SQLite and PostgreSQL `upsert_entity` so later speculative `hunting_lead` writes can never downgrade already-confirmed IOCs.
- **Honest Failure Status & Richer MCP Facts (`engine.py`, `mcp_server.py`):** Investigations where 100% of attempted connectors fail now report `status="failed"` instead of `"completed"`; `investigate_indicator` now returns `facts_total` and up to `50` facts.

### Added
- **SNI-Gated TLS Brand Masquerading Fingerprint (`src/kermion/pivots/data/profiles.json`):** Added `infra_sni_brand_impersonation_vps` requiring both a major-brand TLS certificate CN (`microsoft.com`, `google.com`, etc.) and a multi-tenant commercial VPS hosting org (zero false positives on authentic vendor ASNs).

## [0.2.1] - 2026-12-23

Hardening release resolving 7 real-world bugs uncovered by live blind Frontier LLM agent dogfooding (`INC-2026-8841`, zero web search, zero LLM API key).

### Security
- **Adversarial ACH Taint Immunity (`src/kermion/hypothesis_loop.py`):** Removed the `TAINT-PI -> H1: I` penalty so adversaries cannot deliberately inject prompt-injection payloads into pastes to suppress or flip `H1` in auto-ACH; tainted receipts now surface as a dedicated `prompt_injection_taint_corroboration` gap and confidence ceiling only when clean independent origins `< 2`.
- **Wildcard IP-Reflection DNS Hygiene (`src/kermion/hygiene.py`):** Added deterministic `REROUTE` quarantine (`wildcard_ip_reflection_dns`) for dynamic IP-reflection services (`.sslip.io`, `.nip.io`, `.xip.io`, `.lvh.me`, `.localtest.me`, `.traefik.me`) so they never leak into Confirmed IOC blocklists.
- **Defanged Report Objective Header (`src/kermion/reporting/generator.py`):** Report metadata headers now deterministically defang raw IPv4s (including CDN decoys) and URLs inside `Objective / PIR`.

### Added
- **MCP v2 Inspection & Persistence Tools (`src/kermion/mcp_server.py`, now 23 built-in tools):**
  - `get_receipt_detail`: inspects sanitized/nonce-quarantined raw JSON payloads of immutable SHA-256 receipts under the TLP ceiling.
  - `get_entity_details`: inspects full Dual-Graph entity attributes (Shodan banners/JARM/TLS/HTTP headers, NVD CVSS/CWEs, CISA KEV refs, MalwareBazaar signatures, OTX pulses) and incident relationships.
  - Persisted `evaluate_ach_matrix(investigation_id=...)` (returning `is_tie` and `confidence_cap`) and `lint_cti_draft(..., save_if_passed=true)` plus inline `custom_sections` on `export_investigation_artifacts` and `export_evidence_bundle` so host Frontier agents' verified BLUF and ACH matrices render directly into `report.md`, `report_interactive.html`, and ZIP bundles.
  - Auto-hydrated `fingerprint_infrastructure(target=..., investigation_id=...)` pulling stored Shodan/VT/InternetDB/certificate/URL attributes straight from the Dual-Graph.
- **Worker Error Telemetry (`src/kermion/engine.py`, `mcp_server.py`):** `InvestigationSummary` and `investigate_indicator` now expose `connectors_attempted`, `connectors_succeeded`, `connectors_failed`, `worker_errors`, `unexplored_remaining`, and `hunting_leads` so DNS/network/API failures never masquerade as silent 0-fact completions.

### Fixed
- **Smoking-Gun Receipt & Fact Richness (`keyless_osint.py`, `tier1_osint.py`):** Deduplicated OTX pulse titles across all pulses (surfacing up to 8 unique titles), retained CISA KEV `cwes`/`dueDate`/`shortDescription`/`notes`, surfaced MalwareBazaar `signature`/`file_type`/`file_arch`/`first_seen`/`tags`, retained NVD 2.0 `description`/`cwes`/`cvss_vector`, and preserved Shodan banners/JARM/TLS/HTTP/SSH/favicon + VirusTotal TLS certificate attributes.
- **Accurate IOC Promotion & Digest Filtering (`tier1_osint.py`, `reporting/generator.py`):** Historical OTX/Validin pDNS neighbors now start as segregated `hunting_lead`s rather than Confirmed IOCs; multi-comma / >55-char newsletter digest strings are excluded from `EntityType.INTRUSION_SET`; MalwareBazaar/ThreatFox hits auto-promote corroborated hashes out of Hunting Leads into Confirmed IOCs; fixed negative CISA KEV text matching bug.
- **Hypothesis Loop, Dreamer, Diamond Model, SSVC & Aliases (`hypothesis_loop.py`, `dreamer.py`, `frameworks.py`, `org_context.py`, `aliases.py`):** Aligned `PREFERRED_CONNECTORS_BY_TYPE` with exact connector names (`nvd_api_2`, `crt_sh`, `abusech_malwarebazaar`); restricted `cdn_origin_unwrap` gaps strictly to CDN traps (excluding ISP/VPS PTRs and `sslip.io`); excluded 0-hit negative receipts and commercial VPS ASNs (`AS20473`, etc.) from Dreamer corroboration and matched hygiene `contradicts` lineage accurately; stopped classifying attacker-IP OpenSSH CPEs / RDAP abuse contacts as `Victim / Targeting` in `diamond_model` while surfacing KEV-affected victim products; added `cvss` & `automatable` support to `evaluate_ssvc` and MCP `triage_security_artifact`; added `UNC6201`, `UNC5221`/`VerdantBamboo`, `BRICKSTORM`, and `GRIMBOLT` alias entries.

## [0.2.0] - 2026-12-23

### Security
- Enforced per-run 64-bit cryptographic nonce quarantine envelopes (`ADR-001`) stripping attacker-forged boundary tags and bidi Unicode (`src/kermion/policy.py`).
- Hardened SSRF protections in Python (`policy.py`, `hygiene.py`) and Go (`go/egress-proxy/`) against NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), Teredo (`2001::/32`), IPv4-mapped IPv6 (`::ffff:0:0/96`), CGNAT/Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`), RFC 2544 (`198.18.0.0/15`), and `3xx` metadata redirects.
- Added zero-dependency Go 1.22 out-of-process egress proxy sidecar (`go/egress-proxy/`, `CF-021`) with anti-DNS-rebinding `SafeDialContext`, `TLP:RED` network kill-switch, domain allowlist, constant-time auth, and SHA-256 JSONL audit logging.

### Added
- **PostgreSQL 16 Full Parity & 3-Service Docker Compose Stack (`CF-006`, `src/kermion/storage_pg.py`, `Dockerfile`, `docker-compose.yml`):** 100% public method/signature parity with SQLite `DualGraphStore`, full schema migrations (incl. `hop_depth`, `rsi_lessons`, `dreamer_batches`, `payload_canonical`), `open_dual_graph_store()` auto-router, and loopback-hardened Compose stack wiring `Kermion -> Go Egress Proxy + Postgres 16`.
- **High-Signal Adversary Infrastructure Fingerprinting (`CF-014`, `src/kermion/pivots/fingerprints.py`):** Offline declarative multi-signal profiles for Cobalt Strike, Sliver, Havoc, LummaC2, Evilginx, Tycoon2FA/Salty2FA, ClickFix lures, SOHO ORB relays, and LOTS (`kermion fingerprint` + 21st MCP tool `fingerprint_infrastructure`).
- **Bi-Temporal Graph Replay Time-Slider (`CF-058`, `src/kermion/reporting/html_report.py`):** Interactive Play/Pause + timeline slider stepping through entity/edge discovery timestamps inside the air-gapped XSS-safe HTML dossier with stable non-jumping node coordinates.
- **Technical Research Report (`docs/RESEARCH_REPORT.md`):** Publication-grade ablation tables across the 120-case zero-leakage ML cascade, GTIG `ARMORY CASTLE` blind rediscovery, `CF-074` semantic clustering, Track D full-stack replay, and Go/Python trust boundaries.
- **Active Hypothesis-Driven ACH Orchestrator & MCP Workflow (`src/kermion/hypothesis_loop.py`, `llm_planner.py`, `mcp_server.py`):** Synthesizes 3 MECE competing hypotheses from verified `[F#]` facts, ranks `InformationGainGap`s (CDN unwrap, ACH tie-breakers, hunting lead corroboration, Linchpins), wires evidence-gated RSI prior outcomes into `system_dynamic_tail`, embeds `llm_telemetry.json` into ZIP bundles, and adds MCP tools `propose_hypothesis_driven_step`, `export_evidence_bundle`, `cluster_campaigns`, and `fingerprint_infrastructure` (21 built-in tools).
- **Semantic Campaign & Frontier AI-Misuse Clustering (`CF-074`, `src/kermion/ml/clustering.py`):** Cohesion-gated multi-view L2 TF-IDF average-linkage clusterer + pluggable dense embeddings hook (`TLP:RED` loopback enforced) with exact ARI (`1.0000`), NMI (`1.0000`), Purity (`1.0000`), False-Merge Rate (`0.0000`), and Singleton Recall (`1.0000`) over a 30-artifact benchmark.
- **Calibrated Offline Stage-1 ML Injection Detector (`src/kermion/ml/classifier.py`):** Fixed underscore char-split regex & char n-gram sublinear TF scaling and added structural meta-quote/detection-rule awareness with anti-prefix-smuggling guard (zero data leakage), cutting 120-case noisy FPR 4× (`13.33% -> 3.33%`) and lifting offline Stage-1 `F1` (`0.7965 -> 0.8727`) and `PR-AUC` (`0.9444 -> 0.9826`) while keeping 100% of attacks inside Stage-2 cascade coverage.
- **Track D End-to-End Multi-Step Investigation Replay Benchmark (`src/kermion/evals/replay_benchmark.py`):** 5 full-stack offline replay scenarios (`kermion eval --track replay`, enforced in CI) verifying IOC precision, trap suppression, ACH calibration, prompt-injection defense, AST PoC vetting, DuckDB AI hunting, and ZIP bundle integrity (`5/5` pass in `2.1s`).
- **Offline Self-Verifying ZIP Evidence Bundles (`src/kermion/evidence_bundle.py`):** `kermion bundle-export` and strict in-place `kermion verify-bundle` (zip-bomb, path-traversal, symlink, duplicate-entry, receipt SHA-256, and out-of-band `--sha256` checks).
- **Embedded Offline CTI Knowledge Pack (`src/kermion/knowledge/`):** 52 SHA-256-verified entries across MITRE ATT&CK, MITRE ATLAS, DeepMind Frontier Safety Framework (FSF), and CWE with 0ms offline CLI (`kermion knowledge`) and MCP tool (`knowledge_lookup`).
- **Evidence-Gated RSI Shadow Lessons & Tool-Free Dreamer (`src/kermion/rsi.py`, `src/kermion/dreamer.py`, `docs/RSI.md`):** Receipt-grounded cross-run lessons (`off | shadow | inject`, auto-retiring on retraction) and tool-free candidate-only consolidation (`<= 6` proposals) exposed via CLI and MCP (`dreamer_reflect`).
- **LLM Context Telemetry, Cache-Prefix Split & Async TTL-Cached OSINT (`src/kermion/llm.py`, `src/kermion/egress.py`):** Size-only byte/p50/p90/pro-rata prompt telemetry, KV-cacheable static system prefix split, `NoiseProfile` (`quiet | balanced | aggressive`), TLP-safe SQLite disk TTL cache, and `AsyncConnectorDispatcher`.
- **Enterprise Repo Docs & Visual Showcase:** Minimalist SVG logo (`assets/logo.svg`), real GTIG `ARMORY CASTLE` HTML dossier screenshots (`assets/screenshots/`), `docs/ARCHITECTURE.md` (ADR-001..ADR-006), `SECURITY.md`, `CONTRIBUTING.md`, PR template, and dual Python/Go GitHub Actions CI.

### Earlier Sprints (Sprints 1–7)
- **Sprint 7:** 120-case External Noisy ML Benchmark (`F1=0.9917`, `0%` bypass, `$0.00299` on 2-stage cascade), declarative JSONPath MCP field extraction + `kermion mcp-pin`, PDF/DOCX/HTML/Sandbox & STIX 2.1 ingestion, `--allow-internal-assets` RFC1918 internal-only firewall, Python AST static analyzer in `FakePoCScanner`.
- **Sprint 6:** Confirmed IOC vs. Unverified Hunting Lead segregation + Commercial VPS `/24` guard (`100%` confirmed IP precision on blind GTIG `ARMORY CASTLE` Run #4), ACH tie-breaker & ICD 203 `confidence_cap`, Closed-Loop AI Mitigation Compiler (`CF-075`), Stored XSS & loopback TLP hardening.
- **Sprints 1–5:** Dual-Graph SQLite store & Postgres schema, Planner-Worker Active-SLAM engine, Pivot Hygiene kernel, ACH + Admiralty anti-circular grading, 5-tier Anti-Slop reporting & air-gapped HTML dossier, Built-in MCP Server v2 (Zero-LLM-Key mode), DuckDB/BigQuery multi-million-row AI abuse SQL hunting, Frontier AI Trace Forensics pack.
