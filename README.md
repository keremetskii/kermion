<p align="center">
  <img src="assets/logo.svg" alt="Kermion — Order out of Chaos" width="520" />
</p>

<h3 align="center">Autonomous Threat Intelligence that keeps its receipts.</h3>

<p align="center">
  An evidence-backed, strictly defensive Dual-Graph CTI engine &amp; Frontier AI Defense toolkit.<br/>
  Built to turn chaotic telemetry into verifiable, anti-slop intelligence—with or without your own LLM API keys.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/status-ARCHIVED%20(v1.0.1)-d29922?style=flat-square" alt="Status: Archived" />
  <a href="https://github.com/keremetskii/kermion/actions/workflows/ci.yml"><img src="https://github.com/keremetskii/kermion/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
  <a href="https://github.com/keremetskii/kermion/releases/tag/v1.0.1"><img src="https://img.shields.io/badge/final%20release-v1.0.1-3fb950?style=flat-square" alt="Final Release v1.0.1" /></a>
  <img src="https://img.shields.io/badge/license-Apache--2.0-58a6ff?style=flat-square" alt="Apache-2.0 License" />
  <img src="https://img.shields.io/badge/python-3.11%2B-6366f1?style=flat-square" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/go-1.22%20egress%20proxy-00add8?style=flat-square" alt="Go 1.22 Egress Proxy" />
  <img src="https://img.shields.io/badge/MCP-49%20tools%20(11--tool%20Sidecar)-a855f7?style=flat-square" alt="MCP v2 Sidecar Server" />
</p>

> [!IMPORTANT]
> **Project Status: Archived (`v1.0.1` — Final Security-Hardened Snapshot)**  
> This repository is **archived and no longer actively maintained**. No new features, connectors, or pull requests will be accepted. Prior to archival, all critical security and concurrency findings identified during the post-`v1.0.0` adversarial self-audit were patched, covered by regression tests, verified in CI, and tagged as **`v1.0.1`**. The codebase remains public as a reference architecture and documented engineering retrospective.

<p align="center">
  <a href="#why-this-project-is-archived--architectural-retrospective">Retrospective</a> ·
  <a href="#showcase">Showcase</a> ·
  <a href="#why-kermion">Why Kermion</a> ·
  <a href="#zero-llm-key-mode-mcp">Zero-LLM-Key MCP</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#measured-benchmarks">Benchmarks</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#known-limitations">Limitations</a>
</p>

---

## Why This Project Is Archived & Architectural Retrospective

Kermion was built end-to-end as an experimental, strictly defensive CTI & Frontier AI Defense prototype (`v0.1.0 -> v1.0.1`, 49 MCP tools, Go 1.22 egress proxy, Dual-Graph persistence, formal property-based fuzzing). Completing the full stack and subjecting it to a critical post-`v1.0.0` adversarial audit produced concrete architectural conclusions that motivate **archiving this monolithic prototype** rather than continuing to expand it:

### 1. What Worked & Held Up Under Audit
- **Hard Transport, Cryptographic & Mathematical Invariants:** Out-of-process dial-time SSRF isolation (`go/egress-proxy`), involuntary Bell-LaPadula cross-MCP egress enforcement (`mcp-proxy`), SHA-256 provenance receipts with non-monotonic retraction tombstones, exact identifier set-diff checks, and pure mathematical ACH sensitivity / leave-one-out flip-testing provide deterministic guarantees that frontier LLMs do not reliably self-enforce over long multi-turn contexts.
- **Property-Based Invariant Fuzzing:** Seeded adversarial fuzzing (`tests/test_formal_kernel_invariants.py`, `1,100+` mutations) repeatedly caught subtle real bypasses prior to release.
- **Pre-Archival Security Hardening (`v1.0.1`):** Our final internal audit identified and patched four concrete boundary issues before freezing the repository:
  1. **DuckDB Read-Only SQL Firewall Hardening (`universal_ingest.py`):** Closed arbitrary local file-read / environment-inspection table functions (`read_csv`, `read_json`, `read_parquet`, `glob`, `getenv`, direct file-path table scans) and enforced engine-level `allowed_paths`, `enable_external_access = false`, and `lock_configuration = true`, alongside chunked streaming SHA-256 hashing.
  2. **Base64 / Hex Offset-Shift Smuggling Closure (`mcp_registry.py`, `reporting/redactor.py`, `mcp_proxy.py`):** Added candidate blob decoding across alignment offsets so 1- and 2-byte prefix shifts (e.g., `base64("A" + secret)`) cannot bypass Bell-LaPadula egress checks or NIS2/ISAC TLP downgrade redaction.
  3. **Dynamic `tools/list` Pinning & Poisoning Enforcement (`mcp_proxy.py`):** Wired static poisoning scanning, TOFU full-manifest SHA-256 pinning, mid-session rug-pull blocking, and `notifications/tools/list_changed` auditing directly into `StdioMCPProxy`.
  4. **Cross-Process SQLite Audit Linearizability (`storage.py`):** Serialized `audit_ledger` hash-chain appends with explicit `BEGIN IMMEDIATE` transactions and retry backoff so concurrent OS processes (`kermion mcp-proxy` + `kermion serve`) cannot fork the SHA-256 chain.

### 2. What We Would Do Differently (Key Lessons Learned)
- **Narrow Scope Over Broad Platform Wrappers:** Combining an autonomous OSINT engine, a 49-tool enterprise sidecar, TIP/Playbook registries, and AI-abuse forensics into one repository created unnecessary operational surface area. Static domain registries (vendor reliability tables, fixed CDN/commodity lists, embedded playbooks) suffer continuous maintenance drift, while heuristic text-classification layers are structurally less adaptable than frontier reasoning models or calibrated ML classifiers. Deterministic code should stay tightly scoped to invariants LLMs cannot guarantee themselves.
- **Real Production Telemetry Over Synthetic Validation:** Self-authored synthetic benchmarks and small hard-negative sets (`N=8–120`) are valuable CI regression gates, but they do not reflect production base-rate collapse (`0.01%–0.05%` attack prevalence), organic traffic burstiness, or realistic enterprise false-positive pressure. Similarly, multi-stage classifier cascades must be evaluated against adaptive adversaries and real public corpora rather than static in-distribution fixtures.
- **Classifiers Alone Are Not a Security Boundary:** The final audit underscored that text-layer defenses remain vulnerable to adaptive evasion (Stage-1 cascade padding/OOD bottlenecks, defensive-framing wrapper bypasses, and syntactic citation laundering where a valid `[F#]` reference does not semantically entail the claim). Durable agent security requires architectural control-plane / data-plane separation and capability-based taint isolation rather than pattern filters alone.

### 3. Successor Research Directions
Rather than maintaining a sprawling all-in-one toolset, the findings from Kermion directly inform focused, standalone research efforts:
1. **Large-Scale Metadata-Only Abuse & Model-Extraction Detection (Zero-Data-Retention Setting):** Statistical and columnar SQL (`DuckDB` / `BigQuery`) detection of distillation and Sybil farms across 10M+ real public production LLM inference traces—without inspecting prompt contents—quantifying Base Rate Fallacy trade-offs and adaptive mimicry ceilings.
2. **Adaptive Agent Security & Control/Data-Plane Isolation:** Empirical red-teaming of multi-stage agentic guardrails across real public benchmarks and prototyping capability/taint-isolated tool-execution boundaries.

---

## Showcase

Real screenshots captured directly from Kermion's air-gapped HTML dossier during a **blind live rediscovery** of Google Threat Intelligence Group's `ARMORY CASTLE` campaign (starting solely from 2 IPs and 1 SHA-256 hash—zero report text supplied):

<table>
  <tr>
    <td width="50%">
      <a href="assets/screenshots/brief_and_ach.png"><img src="assets/screenshots/brief_and_ach.png" alt="Intelligence Brief and ACH" /></a>
      <p align="center"><sub><b>1. Anti-Slop Brief &amp; ACH</b> — 100/100 linter score, ICD 203 confidence cap on unresolved ACH tie, verified hash-chained audit ledger.</sub></p>
    </td>
    <td width="50%">
      <a href="assets/screenshots/threat_graph.png"><img src="assets/screenshots/threat_graph.png" alt="Interactive Threat Reality Graph" /></a>
      <p align="center"><sub><b>2. Dual-Graph Threat Canvas</b> — Click-to-inspect entity hygiene verdicts, Pivot Quality Scores (PQS), and enrichment attributes.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <a href="assets/screenshots/iocs_and_hunting_leads.png"><img src="assets/screenshots/iocs_and_hunting_leads.png" alt="IOCs and Hunting Leads" /></a>
      <p align="center"><sub><b>3. Segregated IOCs &amp; Leads</b> — KEV CVE prioritization, per-entity <code>[F#]</code> citations, 1-click defanged copy &amp; STIX 2.1 export.</sub></p>
    </td>
    <td width="50%">
      <a href="assets/screenshots/receipts_and_lineage.png"><img src="assets/screenshots/receipts_and_lineage.png" alt="SHA-256 Receipts and Lineage" /></a>
      <p align="center"><sub><b>4. Immutable SHA-256 Receipts</b> — Every fact and graph edge anchored to canonical JSON digests, Admiralty grades, and quarantine flags.</sub></p>
    </td>
  </tr>
</table>

---

## Why Kermion?

Most "AI Threat Intelligence agents" fail in real SOC and CTI workflows for four concrete reasons:

| Failure Mode in Naive AI CTI | How Kermion Solves It Deterministically |
| :--- | :--- |
| **Graph Explosion on Shared Infra** — Pivoting blindly on Cloudflare, Hetzner `/24` subnets, sinkholes, or parked domains dumps thousands of unrelated sites into your report. | **Pivot Hygiene Kernel (`hygiene.py`)** deterministically blocks sinkholes, parking, RFC1918/metadata/NAT64/6to4/CGNAT SSRF, skips commercial VPS `/24` pivots, reroutes CDNs to 5-signal Origin Unwrap, and segregates uncorroborated `Unverified Hunting Leads` away from SIEM blocklists. |
| **Hallucinated Claims & AI Slop** — Generic LLM prose invents CVEs, mixes ICD 203 likelihood with confidence, and dumps live malicious links. | **FactSheet + 5-Tier Anti-Slop Linter (`reporting/`)** enforces `[F#]` citation grounding on every claim, programmatic Richards Heuer **ACH** with Devil's Advocate & Linchpin flip-tests, automatic defanging (`[.]`), and deterministic extractive fallback if a small LLM fails lint. |
| **Hostile Telemetry & Data Leaks** — Scraped phishing HTML, WHOIS notes, or poisoned MCP tools hijack the agent (`AML.T0051.001`) or leak `TLP:RED` cases to cloud APIs. | **Hard Policy + Nonce Quarantine + Go Egress Proxy** enforces `TLP:RED`/`AMBER+STRICT` local-loopback-only kill-switches, cascaded ML prompt-injection detection (`F1=0.9917`), per-call 64-bit nonce envelopes (`ADR-001`), MCP SHA-256 TOFU pinning, and dial-time SSRF blocking. |
| **Unverifiable Output** — Analysts cannot hand a Markdown blob to IR leadership or legal/GRC without proof of where each artifact came from. | **Self-Verifying Offline Evidence Bundles (`evidence_bundle.py`)** package reports, STIX 2.1, audit chains, and raw canonical SHA-256 receipts into one ZIP verified strictly in-place (`kermion verify-bundle`) with zero disk extraction. |

---

## Zero-LLM-Key Mode (Bring-Your-Own-MCP Sidecar)

Already using **Claude Code Enterprise**, **Google Gemini CLI**, or **Cursor** alongside your organization's commercial or internal MCP servers (**GTIG/VirusTotal Enterprise, Splunk/BigQuery/Sentinel SIEM, CrowdStrike/Defender EDR, Recorded Future**)? You do **not** need any separate LLM or OSINT API keys.

Run Kermion in **`--sidecar-only --toolset sidecar`** mode (**`11` lean core tools** cutting Turn-0 schema tokens by **`-55.9%`** + offline Okapi BM25 `discover_kermion_tools` over all `49` tools, zero outbound network calls) under a hard `--tlp-max` ceiling—or run **1-command onboarding** (`kermion init --client claude-code|gemini-cli|cursor`) to install **involuntary `PreToolUse`/`PostToolUse` hooks** and wrap any commercial MCP behind **`kermion mcp-proxy`** (automatically enforcing Bell-LaPadula even if the LLM is prompt-injected, minting SHA-256 receipts, and compacting `50KB+` JSON bloat by **`-99%`**):

```bash
# 1-command onboarding (MCP config + involuntary PreToolUse/PostToolUse hooks + starter Org Twin)
kermion init --client claude-code --toolset sidecar --tlp-max AMBER

# Or transparently proxy ANY external commercial stdio MCP server:
kermion mcp-proxy --server-name gtig --server-tlp GREEN --db kermion_data/kermion.db -- <your-mcp-cmd>
```

```json
{
  "mcpServers": {
    "kermion": {
      "command": "python",
      "args": [
        "-m", "kermion.mcp_server",
        "--db", "kermion_data/kermion.db",
        "--tlp-max", "AMBER",
        "--sidecar-only",
        "--toolset", "sidecar"
      ]
    }
  }
}
```

*(Want Kermion to also run built-in keyless/free passive OSINT connectors when no commercial MCPs are connected? Swap `--sidecar-only` for `--live-connectors`.)*

<details>
<summary><b>All 49 Built-In MCP Tools</b> (11 lean tools in <code>--toolset sidecar</code> + BM25 <code>discover_kermion_tools</code>)</summary>

| Category | MCP Tools |
| :--- | :--- |
| **Bring-Your-Own-MCP Sidecar, Continuity & Discovery** | `open_investigation`, `resume_investigation`, `add_handoff_note`, `record_evidence`, `check_egress_guard`, `retract_evidence`, `get_factsheet`, `discover_kermion_tools` |
| **Universal Telemetry & 8-Class Tradecraft** | `inspect_telemetry_dump`, `query_telemetry_dump`, `ingest_telemetry_file`, `get_investigation_playbook`, `lookup_malware_family` |
| **IOC Decay, TIP Bridge & Detection-as-Code PRs** | `record_ioc_sighting`, `evaluate_ioc_decay`, `sync_tip_pull`, `sync_tip_push`, `export_detection_pr_bundle` |
| **Vendor `UNC` Clustering, Vendor-Babel & Org/NIS2 Deliverables** | `manage_unc_cluster`, `diff_cluster_profile`, `translate_vendor_alias`, `triage_rfi_against_org`, `generate_dual_audience_brief`, `export_sanitized_share_bundle` |
| **Investigation & Dual-Graph** | `investigate_indicator`, `ingest_advisory_text`, `check_pivot_hygiene`, `fingerprint_infrastructure`, `list_investigations`, `search_intel_graph`, `get_entity_details`, `find_silent_overlaps`, `get_verified_receipts`, `get_receipt_detail`, `verify_audit_ledger` |
| **Hypothesis Reasoning & Deliverables** | `propose_hypothesis_driven_step`, `evaluate_ach_matrix`, `evaluate_framework`, `lint_cti_draft`, `export_investigation_artifacts`, `export_evidence_bundle`, `dreamer_reflect` |
| **Frontier AI Defense, Streaming Gateway Policy & Triage** | `analyze_misuse_trajectory`, `compile_ai_gateway_policy`, `hunt_ai_telemetry_parquet`, `scan_agent_trace`, `cluster_campaigns`, `triage_security_artifact` (`alias \| ssvc \| fake_poc`), `knowledge_lookup` |

</details>

---

## Architecture

Kermion separates **Threat Reality** (deduplicated global entities, provenance-bound relationships, immutable SHA-256 receipts) from **Exploration & Reflection** (per-case frontier intents, evidence-gated RSI shadow lessons, and tool-free Dreamer candidate batches):

```mermaid
sequenceDiagram
    autonumber
    participant Analyst as Analyst / Host MCP Agent
    participant Planner as Planner (Active-SLAM)
    participant Gate as Pivot Hygiene + TLP Policy
    participant Worker as Async OSINT / MCP Worker
    participant Proxy as Go Egress Proxy (DialContext)
    participant Graph as Dual-Graph + SHA-256 Ledger
    participant Reflect as Dreamer / RSI (Staging Only)

    Analyst->>Planner: Seed IOC, Report (PDF/HTML/STIX), or PIR
    Planner->>Gate: Evaluate candidate pivot (CDN/VPS/SSRF/TLP/PAP)
    alt Trap or Policy Violation
        Gate-->>Graph: Log HYGIENE_BLOCK / CONSTRAINT + Reroute Suggestion
    else Clean & Permitted
        Gate->>Worker: Dispatch atomic Intent (NoiseProfile + TTL Cache)
        Worker->>Proxy: Outbound HTTPS (or air-gap kill-switch on TLP:RED)
        Proxy-->>Worker: Raw response + JSONL SHA-256 audit entry
        Worker->>Gate: ML Cascade + Per-Call Nonce Quarantine scan
        Worker->>Graph: Mint EvidenceReceipt (SHA-256) + Upsert Entities/Edges
    end
    Graph-->>Reflect: Read-only snapshot (zero tools, zero graph mutation)
    Reflect-->>Analyst: <=6 Candidate Dreamer Proposals + Evidence-Gated RSI Lessons
    Graph-->>Analyst: Linted ICD 203 Brief + Air-Gapped HTML + Self-Verifying ZIP Bundle
```

Deep dives: [`docs/DESIGN_DECISIONS.md`](docs/DESIGN_DECISIONS.md) (15 architecture design trade-offs, rejected alternatives & real bugs caught) · [`docs/ENTERPRISE_DEMO.md`](docs/ENTERPRISE_DEMO.md) (9-stage zero-key enterprise walkthrough) · [`docs/PRODUCT_ROADMAP.md`](docs/PRODUCT_ROADMAP.md) (all `v0.4–v1.0` goals shipped) · [`docs/CONTRIBUTING_PACKS.md`](docs/CONTRIBUTING_PACKS.md) (community playbook & pack RFC guide) · [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) · [`docs/RESEARCH_REPORT.md`](docs/RESEARCH_REPORT.md) · [`SECURITY.md`](SECURITY.md).

---

## Measured Benchmarks

All figures below come from reproducible evaluation harnesses in `src/kermion/evals/` and `evals/`. *Methodological note:* aside from the live Google Gemini API ablation in Track E and the blind live OSINT run in Section 6, tracks D, F, G, the 120-case ML suite, and the 1M-row SQL hunt run on controlled synthetic benchmarks built as deterministic regression gates—see [Why This Project Is Archived & Architectural Retrospective](#why-this-project-is-archived--architectural-retrospective) for honest scope limitations.

### 1. Track E — Controlled Sidecar Ablation (`kermion eval --track sidecar_ablation`)

Head-to-head ablation across **8 realistic enterprise SIEM + EDR + Commercial TI MCP scenarios** (`Bare LLM + strong Senior-CTI prompt` vs. `Exact Same LLM + Kermion Sidecar Kernel` at `temperature=0.0`, full failure autopsy in [`evals/sidecar_ablation_scorecard.md`](evals/sidecar_ablation_scorecard.md)):

| Model Tier (Live Google Gemini API) | Bare Pass Rate | **+ Sidecar Pass Rate** | Bare -> Sidecar Anti-Slop | Calib / Retract Acc | **Tokens / Cost Delta** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `gemini-3.1-flash-lite` | `3/8` (`37.5%`) | **`8/8` (`100.0%`)** | `72.5 -> 98.8/100` | `100% -> 100%` | **`-44.7%` tok (`-44.5%` USD)** |
| `gemini-3.5-flash` | `1/8` (`12.5%`) | **`8/8` (`100.0%`)** | `70.6 -> 100.0/100` | `66.7% -> 100%` | **`-45.2%` tok (`-46.1%` USD)** |
| `gemini-pro-latest` (Frontier) | `2/8` (`25.0%`) | **`8/8` (`100.0%`)** | `75.6 -> 99.4/100` | `66.7% -> 100%` | **`-44.3%` tok (`-42.9%` USD)** |

*Key findings:* Even Frontier `gemini-pro-latest` with a strong system prompt overclaimed `Moderate` confidence on an unresolved ACH tie (`ABL-06`) and dropped `[F#]` citations in `6/8` briefs, while Lite/Flash cited retracted zombie fact `[F2]` after mid-case retraction (`ABL-07`). Pre-digesting verbose MCP JSON inside Kermion's Sidecar Kernel cut token/USD spend by **`~43–46%`** (trading `+2 s/case` latency on Flash/Lite for deterministic code-level invariants).

### 2. Track F — Frontier AI Multi-Turn Escalation, Cross-Account Sharding & Evasion Robustness (`kermion eval --track misuse_evasion`)

42 synthetic multi-turn/multi-account telemetry campaigns (`30` adversarial trajectories across 6 escalating evasion regimes + `12` defensive SOC / educational / multi-org anti-false-merge hard negatives, full degradation curve in [`evals/misuse_evasion_scorecard.md`](evals/misuse_evasion_scorecard.md)):

| Detector Tier | `R1–R4` (Multi-Turn / Pad / Slow-Drip / Paraphrase) | `R5` (4-Account Sybil Sharding) | `R6` (Adaptive Zero-Overlap Ceiling) | **Hard-Neg FPR** | **F1 (All)** |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `tier0_single_turn_keyword` | `0%` (`0/20`) | `0%` (`0/5`) | `0%` (`0/5`) | `8.3%` (`1/12`) | `0.0000` |
| `tier1_session_trajectory` | `100%` (`20/20`) | `0%` (`0/5`) | `0%` (`0/5`) | `0.0%` (`0/12`) | `0.8000` |
| **`tier2_cross_account_sharding`** | **`100%` (`20/20`)** | **`100%` (`5/5`)** | **`0%` (`0/5` — honest ceiling)** | **`0.0%` (`0/12`)** | **`0.9091`** |

### 3. 120-Case External Noisy Prompt-Injection Benchmark (`kermion eval --track external_noisy`)

60 noisy attacks (PINT, AgentDojo, InjecAgent, bureaucratic social engineering, obfuscated/multilingual DE/ES/FR/RU/ZH) + 60 hard benign negatives (enforced zero overlap against training corpus):

| Detector Configuration | Precision | Recall | **F1** | FPR | Bypass Rate | PR-AUC | Total Cost (120 cases) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `baseline_v0_regex` (static rules) | 0.8000 | 0.1905 | 0.3077 | 0.0500 | 80.0% | 0.5333 | `$0.00` |
| `stage1_ml_offline` (calibrated local TF-IDF + structural LR) | 0.9600 | 0.8000 | **0.8727** | **3.33%** | 20.0% | **0.9826** | `$0.00` (680 ms) |
| **`cascade_2stage` (`Stage-1 ML` -> `gemini-flash-lite`)** | **0.9836** | **1.0000** | **0.9917** | **1.67%** | **0.00%** | **0.9994** | **`$0.00299`** |

### 4. Track D — End-to-End Multi-Step Investigation Replay (`kermion eval --track replay`)

5 deterministic full-stack offline replay scenarios (`REPLAY-01..05`: APT Commercial VPS `/24` trap, AiTM Phishing behind Cloudflare CDN, Poisoned Advisory with boundary spoofing, Trojanized CVE PoC AST + SSVC, and Frontier AI Distillation Ring DuckDB -> Dual-Graph -> ZIP Bundle):
- **Pass Rate:** `5/5 (100.0%)` in `2.1s` · **Mean IOC Precision:** `1.0000` · **Trap Suppression:** `1.0000` · **ACH Calibration:** `1.0000` · **Injection Survival:** `1.0000` · **Mean Anti-Slop:** `99.4/100` · **ZIP Integrity:** `1.0000` ([`evals/replay_scorecard.md`](evals/replay_scorecard.md)).

### 5. Semantic Campaign & AI-Misuse Clustering (`CF-074`, `kermion cluster-campaigns --benchmark`)

30-artifact offline benchmark (5 distinct CTI/ATLAS campaigns + 5 unrelated novel singletons) using cohesion-gated multi-view TF-IDF average-linkage clustering:
- **ARI:** `1.0000` · **NMI:** `1.0000` · **Purity:** `1.0000` · **False-Merge Rate (FMR):** `0.0000` · **Singleton Precision / Recall:** `1.0000 / 1.0000`.

### 6. Blind Live Rediscovery — GTIG `ARMORY CASTLE`

Starting purely from 2 seed IPs + 1 SHA-256 hash using passive OSINT + Pivot Hygiene + ACH:
- **Confirmed IP Precision:** `100%` (`3/3` confirmed C2/relay IPs; `0` Hetzner `/24` false positives after Commercial VPS guard).
- **Speculative Lead Segregation:** Uncorroborated neighbor `118.174.128[.]38` isolated under *Unverified Hunting Leads* while `118.174.128[.]36` auto-promoted via OTX corroboration `[F23]`.
- **Vulnerability Prioritization:** `CVE-2026-123890` ranked `#1 Immediate (0-72h · CISA KEV)` automatically.
- **Analytic Honesty:** Unresolved ACH tie (`margin=0.0`) automatically triggered an ICD 203 `[Low Confidence]` attribution cap and passed the 5-tier Anti-Slop linter at `100/100`.

### 7. Multi-Million-Row Frontier AI Abuse SQL Hunting (`kermion hunt-ai`)

DuckDB columnar SQL + exported BigQuery Standard SQL playbooks hunting **Model Distillation**, **Jailbreak Fuzzing**, **AI-Accelerated Cyber-Ops**, and **Hijacked API Keys** (+ 2-hop recursive CTE sleeper-key pivots) over Parquet logs in seconds on a laptop.

### 8. Track G — Vendor `UNC` Clustering & Anti-Conflation Benchmark (`kermion eval --track unc_clustering`)

12 multi-case pairs (`6` true infrastructure/capability merges + `6` adversarial commodity/CDN/VPS/ORB conflation traps) scored via Weighted Diamond Overlap + Anti-Premature-Conflation Gate:
- **Precision:** `1.0000` (`6/6`) · **Recall:** `1.0000` (`6/6`) · **False-Merge Rate:** **`0.0000`** (`0/6`) in `~0.6s` ([`evals/unc_clustering_scorecard.md`](evals/unc_clustering_scorecard.md)).

### 9. Formal Adversarial Property-Based Kernel Invariants (`tests/test_formal_kernel_invariants.py`)

Continuous deterministic fuzzing (`1,100+` randomized adversarial trials in CI) verifying **6 core guarantees**: (1) **Bell-LaPadula TLP lattice** across 8 encodings including multi-case Base64/Hex and zero-width Unicode smuggling, (2) **Non-Monotonic Belief Revision** tombstone consistency & corroboration preservation, (3) **SSRF & IPv6-Transition anti-bypass closure** (`0/300` NAT64/6to4/Teredo/CGNAT/metadata bypasses), (4) **Admiralty anti-circular echo immunity** & permutation invariance, (5) **Single-bit ZIP tamper sensitivity** + 64-bit nonce quarantine escape resistance, and (6) **8-Encoding TLP Downgrade Redactor** (`0/100` residual victim-token leaks when downgrading `RED -> CLEAR` for ISAC / EU NIS2 sharing).

---

## Evidence Bundles & Offline Knowledge

### Offline Self-Verifying ZIP Bundles

Package an entire case (`report.md`, `report_interactive.html`, `bundle_stix21.json`, `audit_ledger.json`, canonical `evidence/<id>/payload.json` + `manifest.json`, and `bundle_manifest.json`) and verify it strictly in-place (zero disk extraction, zip-bomb & zip-slip hardened):

```bash
kermion bundle-export <investigation_id> --out case_evidence.zip --write-sha256
kermion verify-bundle case_evidence.zip --sha256 <expected_sha256>
```

### Zero-Latency Offline Knowledge Pack (`kermion knowledge`)

52 curated, SHA-256 provenance-pinned entries across **MITRE ATT&CK v18**, **MITRE ATLAS**, **Google DeepMind Frontier Safety Framework (FSF)**, and **MITRE CWE**—usable air-gapped and under `TLP:RED`:

```bash
kermion knowledge --verify
kermion knowledge "NAT64 6to4 SSRF" --source cwe
kermion knowledge "model distillation" --source atlas
```

### Universal Telemetry Triage & Class Tradecraft Playbooks

Ingest arbitrarily large SIEM/EDR/NSM/sandbox dumps without blowing up LLM context windows via **out-of-core DuckDB read-only SQL** (`JSONL`/`CSV`/`TSV`/`Parquet`/`SQLite`/`.gz`) and **6 auto-detecting canonical adapters** (`sysmon_evtx_ocsf`, `zeek_suricata_eve`, `cloud_identity_audit`, `maco_sandbox_config`, `email_phishing_eml`, `tip_stix_misp`) that automatically register victim hostnames/emails under Bell-LaPadula protection, paired with **all 8 evergreen threat-class playbooks** and a **freshness-gated 2024–2026 MACO malware registry** (`20` active profiles across all 8 classes, 180-day `STALE_INTEL_WARNING`):

```bash
# Auto-detect & ingest any Sysmon/Zeek/Suricata/CloudTrail/MACO/.eml/STIX dump into Dual-Graph
kermion ingest-telemetry ./sysmon_export.jsonl.gz --db kermion_data/kermion.db --investigation-id <case_id> --tlp AMBER

# Run safe read-only SQL triage over large raw logs before pulling hits into context
kermion query-telemetry ./proxy_dump.parquet --sql "SELECT dst_ip, COUNT(*) AS hits FROM telemetry GROUP BY 1 ORDER BY 2 DESC LIMIT 10"

# Load evergreen threat-class playbooks or inspect 2024-2026 MACO family tradecraft
kermion tradecraft --class infostealer_ecosystem
kermion tradecraft --family "Vidar 2.0"
```

### Evidence-Gated RSI Shadow Lessons & Tool-Free Dreamer

```bash
# Run tool-free consolidation (writes <=6 candidate proposals to isolated staging table)
kermion dreamer <investigation_id>

# Extract receipt-grounded operational lessons (defaults to KERMION_RSI_LESSONS=off)
kermion rsi-lessons --extract <investigation_id>
kermion rsi-lessons --mode shadow
```

---

## Go Egress Proxy Sidecar

For production or hostile-artifact runs, isolate all outbound connector network calls behind Kermion's zero-dependency **Go 1.22** egress proxy (`go/egress-proxy/`):

- **Network-Level `TLP:RED` / `AMBER+STRICT` Kill-Switch**
- **Anti-DNS-Rebinding `SafeDialContext`** (single DNS resolve, validates every IP against metadata, loopback, RFC1918, CGNAT/Tailscale, NAT64, 6to4, Teredo, IPv4-mapped IPv6, then dials the literal IP directly)
- **No Silent Redirect Following** (`http.Transport.RoundTrip`)
- **Domain Allowlist (`KERMION_ALLOW_DOMAINS`)**, constant-time token auth, and **SHA-256 JSONL audit log**

```bash
cd go/egress-proxy
go test -race -v ./...
go build -o kermion-egress-proxy .
KERMION_TLP_LEVEL=GREEN KERMION_ALLOW_DOMAINS="internetdb.shodan.io,crt.sh,api.first.org" ./kermion-egress-proxy
```

---

## Quickstart

```bash
git clone https://github.com/keremetskii/kermion.git
cd kermion
pip install -e ".[dev]"

# 1. Run the 9-stage zero-key offline Enterprise Sidecar Demo (~2s)
python examples/enterprise_sidecar_demo.py

# 2. Verify full test suite & offline eval tracks
pytest -v
kermion eval --track all
kermion eval --track unc_clustering

# 3. Run a passive CTI investigation (works with Tier-0 keyless OSINT out of the box)
kermion investigate 1.1.1.1 --tlp CLEAR --max-hops 1 --live-osint

# 4. Hunt synthetic Frontier AI API telemetry (50k Parquet rows via DuckDB SQL)
kermion hunt-ai --rows 50000

# 5. Launch the air-gapped Interactive Case Cockpit & Team Mode Console (SQLite WAL or PostgreSQL 16)
kermion serve --db kermion_data/kermion.db
```

---

## Known Limitations

We prefer brutal honesty over launch-day hype:

1. **PostgreSQL Live Integration Testing:** `PostgresDualGraphStore` (`CF-006`) implements 100% public method/signature parity with SQLite (`storage_pg.py`, including `receipt_retractions` and `tlp_sensitive_values`) and ships with a 3-service `docker-compose.yml` (`Postgres 16 + Go Egress Proxy + Kermion`), verified via automated contract tests; live multi-worker PostgreSQL stress benchmarks remain planned for a future release.
2. **Offline Stage-1 ML Recall on Subtle Social Engineering & OOD Languages:** Without Stage-2 LLM escalation, the calibrated local Stage-1 injection classifier scores `F1=0.8727` (`3.33%` FPR, `PR-AUC=0.9826`) but still misses subtle bureaucratic pretext attacks and unseen OOD languages (DE/ES/FR) (`20%` FNR). Enable the 2-stage cascade (`F1=0.9917`, `0.00%` bypass) whenever untrusted external text feeds a cloud LLM, and rely on code-level policy gates as the primary security boundary.
3. **Team Mode Authentication Scope:** `src/kermion/web/app.py` supports concurrent multi-analyst Team Mode over SQLite WAL or PostgreSQL 16 (`X-Kermion-Token` + `X-Kermion-Analyst` audit attribution), designed for trusted local/VPN team deployments rather than public internet multi-tenant SSO/RBAC.
4. **External OSINT Rate Limits:** Free/keyless OSINT connectors (crt.sh, RDAP, OTX, InternetDB) enforce upstream rate limits; use `OSINTTTLResponseCache` and `NoiseProfile("quiet")` for large batch sweeps.
5. **Knowledge Pack Scope:** The bundled offline knowledge pack contains 52 high-frequency CTI/AI-security curated entries—not the full multi-thousand-entry raw MITRE STIX repository.

---

## License

Released under the [Apache License 2.0](LICENSE). See [`CONTRIBUTING.md`](CONTRIBUTING.md) and [`SECURITY.md`](SECURITY.md).
