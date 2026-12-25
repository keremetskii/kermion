---
name: kermion-cti-analyst
description: Bring-Your-Own-MCP Sidecar cognitive investigation engine, involuntary Bell-LaPadula proxy/hooks, out-of-core DuckDB universal telemetry triage (6 canonical adapters), 8 evergreen class tradecraft playbooks + living 20-profile MACO registry, deterministic IOC decay & sightings, bidirectional OpenCTI/MISP bridge, 1-call Detection-as-Code PR packager, vendor-grade UNC clustering & Vendor-Babel, Org Digital Twin RFI + CISO/SOC dual briefs + 8-encoding NIS2/ISAC redactor, streaming Frontier AI misuse & 0%-FPR AI Gateway Policy Compiler, non-monotonic belief revision, passive CTI triage, AI abuse SQL hunting, and MCP/agent trace forensics powered by Kermion MCP (49 tools, 11-tool lean sidecar + BM25 discovery, Zero-LLM-Key mode).
---

# Kermion CTI Analyst Workflow Skill

Use this skill whenever the user runs a CTI investigation alongside commercial/internal MCP servers (Splunk, BigQuery, Sentinel, CrowdStrike, GTIG/VT Enterprise, Recorded Future), audits an untrusted threat advisory, hunts LLM API telemetry for Frontier AI misuse, or audits an AI agent/MCP execution trace.

## Core Workflows

### 1. Bring-Your-Own-MCP Enterprise Sidecar (`byo_mcp_investigation` — Primary Mode)
1. Call `open_investigation(title=..., objective=..., seed=..., tlp=...)` (zero outbound network calls).
2. Query your connected internal/commercial MCP servers (SIEM, EDR, GTIG, TI platforms).
3. **BEFORE** calling any lower-TLP external MCP server, call `check_egress_guard(investigation_id=..., target_server_tlp=..., proposed_arguments=...)` to enforce Bell-LaPadula cross-MCP non-exfiltration.
4. Record every commercial/internal MCP result into Kermion via `record_evidence` with accurate `provider_family`, `admiralty_reliability` (`A`=internal SIEM/EDR, `B`=commercial TI, `C`=OSINT), `network_zone`, `tlp`, `facts`, `entities`, and `relationships`.
5. Call `propose_hypothesis_driven_step` to identify Information-Gain Gaps; if any observation turns out false positive, call `retract_evidence(investigation_id=..., receipt_id=..., reason=...)` to trigger belief revision and check if ACH flipped.
6. Call `get_factsheet`, run `evaluate_ach_matrix(investigation_id=...)` with 3 MECE hypotheses (including Devil's Advocate), lint your BLUF & Key Judgments via `lint_cti_draft(..., save_if_passed=true)` until `score == 100`, and export via `export_investigation_artifacts` or `export_evidence_bundle`.

### 2. Optional Keyless Passive Indicator Triage (`triage_ioc`)
1. Call `check_pivot_hygiene` on the seed indicator.
2. Call `investigate_indicator(seed=..., tlp=..., max_hops=1, run_live_osint=true)`.
3. Inspect full passive banners/CWEs/pulses via `get_entity_details` / `get_receipt_detail`, auto-hydrate infrastructure fingerprinting via `fingerprint_infrastructure(target=..., investigation_id=...)`, and check `find_silent_overlaps`.
4. Persist ACH (`evaluate_ach_matrix(investigation_id=...)`), validate prose (`lint_cti_draft(..., save_if_passed=true)`), and export HTML/ZIP deliverables.

### 3. Untrusted Advisory / Report Audit (`audit_advisory`)
1. Call `ingest_advisory_text` first (triggers Stage-1 ML prompt-injection quarantine and context-aware IOC extraction).
2. Report any quarantined prompt-injection attempts transparently and verify claims independently.
3. Evaluate competing hypotheses via `evaluate_ach_matrix(investigation_id=...)` and validate with `lint_cti_draft`.

### 4. Frontier AI Abuse SQL Hunting (`hunt_ai_abuse`) & Agent Trace Forensics (`audit_agent_trace`)
1. Call `hunt_ai_telemetry_parquet(parquet_path=..., run_recursive_pivot=true)` to hunt Model Distillation, Jailbreak Fuzzing, Cyber-Ops Misuse, and Hijacked API Keys (+ 2-hop sleeper pivots) mapped to MITRE ATLAS.
2. Call `scan_agent_trace(trace_path=...)` to audit MCP/agent traces against MITRE ATLAS & DeepMind Frontier Safety Framework (FSF).

### 5. Universal Telemetry Dump Triage & Class Tradecraft Playbooks
1. For large raw dumps (`JSONL`/`CSV`/`TSV`/`Parquet`/`SQLite`/`.gz`), call `inspect_telemetry_dump` and run bounded read-only SQL via `query_telemetry_dump` before pulling findings into LLM context.
2. For Sysmon/EVTX/OCSF, Zeek/Suricata EVE, CloudTrail/Entra ID, CCCS MACO/CAPE/Triage configs, `.eml` phishing messages, or STIX/MISP exports, call `ingest_telemetry_file(path=..., investigation_id=..., tlp=...)` to auto-detect, normalize, quarantine, protect victim assets under Bell-LaPadula, and mint immutable SHA-256 receipts.
3. Call `get_investigation_playbook(class_id=...)` (all 8 classes: `infostealer_ecosystem`, `rat_and_c2_frameworks`, `aitm_identity_phishing`, `edge_appliance_nday_apt`, `ransomware_and_iab_extortion`, `software_supply_chain_and_cicd`, `cloud_saas_identity_intrusion`, `frontier_ai_and_agent_misuse`) or `lookup_malware_family(query=...)` to load structured pivot hierarchies, traps, ACH starters, and freshness-checked 2024–2026 MACO tradecraft.

### 6. IOC Decay Watchlists, OpenCTI/MISP Bridge & 1-Call Detection-as-Code PRs
1. Call `record_ioc_sighting` (`positive`, `false_positive`, `expiration`, `reconfirm`) to refresh TTLs or immediately revoke false positives without losing immutable audit history, and `evaluate_ioc_decay` to compile decay-gated SIEM watchlists.
2. Call `sync_tip_pull` and `sync_tip_push` to import/export OpenCTI STIX 2.1 bundles and MISP Events under Bell-LaPadula, Pivot Hygiene, MISP Warninglist, and IOC Decay gates.
3. Call `export_detection_pr_bundle` to generate a ready-to-merge Detection-as-Code PR pack (validated Sigma v2 + SPL/KQL/ES|QL + pos/neg unit tests + YARA-X goodware FP gate + 3D DeTT&CT gaps + PEAK Hunt Cards + Atomic Red Team YAML).

### 7. Vendor `UNC` Clustering, Org Digital Twin RFI, CISO/SOC Dual Briefs & NIS2 Sharing
1. Call `manage_unc_cluster`, `diff_cluster_profile`, and `translate_vendor_alias` for Weighted Diamond Overlap scoring with anti-commodity-conflation gating and living actor semantic diffs.
2. Call `triage_rfi_against_org` and `generate_dual_audience_brief` to map executive RFIs against Org CPEs/ASNs/vendors and compile synchronized 0-IOC CISO + Technical SOC briefs.
3. Call `export_sanitized_share_bundle` to downgrade `TLP:AMBER`/`RED` cases to `TLP:GREEN`/`CLEAR` ISAC or EU NIS2 (24h/72h) bundles with verified `0` residual leaks across 8 encodings and a SHA-256 Redaction Certificate.

### 8. Streaming Frontier AI Misuse & `0%`-FPR AI Gateway Policy Compilation
1. Call `analyze_misuse_trajectory(streaming_mode=true, window_mode="sliding"|"tumbling")` for bounded-memory windowed escalation & Sybil sharding detection with out-of-order watermarking.
2. Call `compile_ai_gateway_policy` to emit deployable `ai_gateway_policy.json` / `.yaml` guardrails verified against Track F's 12 blue-team hard negatives (`0.0%` defender FPR required to pass).
