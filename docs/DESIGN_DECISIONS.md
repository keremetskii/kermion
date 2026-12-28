# Kermion Design Decisions & Engineering Trade-Offs (`v1.0.1` — Final Archived Snapshot)

**Author:** Elisei Keremetskii · **Audience:** Security Architects, Frontier Threat Intelligence Researchers & Reviewers  
**Companion Docs:** [`ARCHITECTURE.md`](ARCHITECTURE.md) · [`RESEARCH_REPORT.md`](RESEARCH_REPORT.md) · [`RSI.md`](RSI.md) · [`../SECURITY.md`](../SECURITY.md)

This document explains **why** Kermion is built the way it is—covering every major architectural choice, the rejected alternatives, the quantitative evidence or real production bugs that forced each decision, and the **honest residual limitations** that remain.

---

## Summary Index of Core Design Decisions

| ID | Design Decision | Primary Invariant / Metric Enforced | Honest Trade-Off |
| :--- | :--- | :--- | :--- |
| **DD-01** | Sidecar-First BYO-MCP Kernel vs. Monolithic Agent | Track E: `12.5–37.5% -> 100%` pass rate; **`-43–46%` tokens/USD** | `+2s/case` Flash/Lite latency (`~1.9x` thinking Pro) |
| **DD-02** | Dual-Graph Separation & Mandatory SHA-256 Receipts | Zero ungrounded edges; deterministic Silent Overlaps | Higher schema complexity; SQLite/Postgres parity maintenance |
| **DD-03** | Non-Monotonic Belief Revision via Tombstones | Zero zombie citations (`ABL-07`); immutable audit chain | Active read paths must filter tombstones consistently |
| **DD-04** | Multi-Encoding Persistent Bell-LaPadula Lattice | `0` cross-MCP leaks across 8 encodings (200 fuzz trials) | Strict blocking on `AMBER+STRICT`/`RED` requires explicit TLP scoping |
| **DD-05** | Pivot Hygiene & Confirmed IOC vs. Hunting Lead Split | GTIG `ARMORY CASTLE`: `44% -> 100%` IP precision (`0` VPS FPs) | Static ASN/CDN lists require periodic sync (`hygiene_sync.py`) |
| **DD-06** | 64-Bit Nonce Quarantine + 2-Stage ML + Go Egress Proxy | 120-case PI `F1=0.9917` (`0%` bypass, `$0.00299`); `0/300` SSRF | Offline Stage-1 misses `20%` bureaucratic pretexts & OOD DE/ES/FR |
| **DD-07** | Anti-Circular Admiralty 6×6 & Taint-Immune ACH | `0` echo-chamber laundering; `100%` ACH tie calibration | Adversarial taint still caps confidence until `>=2` clean origins exist |
| **DD-08** | Evidence-Gated RSI & Tool-Free Dreamer Staging | Zero `AML.T0058` memory poisoning; auto-retire on retraction | Proposals require analyst approval before entering Threat Reality |
| **DD-09** | Multi-Turn State Machine + Cross-Account Sharding Graph | Track F: `100%` recall `R1–R5` (`F1=0.9091`), `0.0%` hard-neg FPR | `R6 Adaptive Zero-Overlap Evasion = 0%` (information-theoretic limit) |
| **DD-10** | Adversarial Property-Based Invariant Testing Culture | 5 seeded fuzz invariants (`1,000+` mutations); CI-gated | Fuzz coverage reflects modeled adversary classes, not formal Coq proofs |

---

## DD-01: Sidecar-First BYO-MCP Kernel vs. Monolithic All-In-One Agent

### Context & Problem
Most open-source AI CTI projects try to bundle an opinionated LLM orchestration loop with brittle scrapers for free OSINT APIs. In real enterprise SOC/CTI teams, analysts **already have** frontier models (`Claude Code Enterprise`, `Gemini CLI`, `Cursor`) and internal/commercial MCP servers (**GTIG/VT Enterprise, Splunk/BigQuery/Sentinel SIEM, CrowdStrike EDR, Recorded Future**). They do not need another fragile scraper—they need deterministic provenance, egress guardrails, hypothesis math, and anti-slop enforcement underneath their existing stack.

### Decision
Expose Kermion's full deterministic engine as a zero-network **`--sidecar-only` MCP server** (`29` tools, `5` prompts, `src/kermion/sidecar.py`, `mcp_server.py`) with 5 core sidecar primitives: `open_investigation`, `record_evidence`, `check_egress_guard`, `retract_evidence`, and `get_factsheet`.

### Alternatives Rejected
- **Prompt-only CTI skill / system prompt:** Fails empirically in Track E even on Frontier `gemini-pro-latest` (`25.0%` pass rate) due to citation grounding drift (`MISSING_CITATION` in 6/8 briefs), ICD 203 overclaiming on unresolved ACH ties (`ABL-06`), and zombie retracted citations (`ABL-07`).
- **Hardcoded commercial API connectors inside Kermion:** High maintenance burden, duplicates enterprise auth/VPN plumbing already solved by each organization's internal MCP servers.

### Empirical Evidence (`Track E`, [`../evals/sidecar_ablation_scorecard.md`](../evals/sidecar_ablation_scorecard.md))
Head-to-head against a fair Senior-CTI system prompt across 8 enterprise SIEM/EDR/TI scenarios on live Google Gemini APIs (`temperature=0.0`):
- **Pass Rate:** `37.5% -> 100.0%` (`gemini-3.1-flash-lite`), `12.5% -> 100.0%` (`gemini-3.5-flash`), `25.0% -> 100.0%` (Frontier `gemini-pro-latest`).
- **FinOps Token Paradox:** Digesting raw verbose MCP JSON into a compact, hygiene-filtered FactSheet inside the zero-network Sidecar **cut total LLM tokens by `44.3%–45.2%`** and **cut USD cost by `42.9%–46.1%`** across every tier (`$0.02697 -> $0.01540` on `gemini-pro-latest`).

### Honest Trade-Off
Adding local ML quarantine + deterministic post-generation linting + 1-step bounded repair adds `~2 s/case` on Flash/Lite (`+15.5–16.6 s` over 8 cases) and `~1.9x` wall time on thinking-enabled `gemini-pro-latest` when a repair retry fires.

---

## DD-02: Dual-Graph Separation & Mandatory SHA-256 Receipt Grounding

### Context & Problem
When an autonomous agent writes free-form hypotheses and raw unverified tool dumps into a single graph table, bad pivots permanently poison institutional memory and analysts cannot verify where any IOC or attribution edge originated.

### Decision
Strictly partition storage (`storage.py`, `storage_pg.py`, `sql/schema_postgres.sql`) into:
1. **Threat Reality Graph** (`entities`, `relationships`, immutable `evidence_receipts` keyed by canonical JSON `content_sha256`). Every `relationship` MUST reference a valid `evidence_receipt_id`.
2. **Exploration Tree** (`investigations`, `exploration_nodes`, `exploration_edges`, `investigation_anchors`), capturing ephemeral intents, hints, hygiene blocks, and per-case reasoning.
3. **Append-Only Audit Ledger** (`audit_ledger`, SHA-256 hash-chained `prev_hash -> entry_hash`).

### Alternatives Rejected
- **Single flat JSON/graph store per case:** Loses cross-campaign institutional memory (`find_silent_overlaps`), allows ungrounded LLM edges, and breaks legal/IR chain-of-custody verification.

### Honest Trade-Off
Maintaining 100% public method & schema parity across zero-setup SQLite and enterprise PostgreSQL 16 requires strict contract tests (`test_postgres_parity.py`) whenever tables evolve.

---

## DD-03: Non-Monotonic Belief Revision via Append-Only Tombstones

### Context & Problem
Real investigations are non-monotonic: a sandbox verdict is revoked as a false positive, a CDN IP turns out to be a shared proxy, or an upstream vendor retracts a misattributed feed entry. Raw LLM context windows are append-only—in Track E (`ABL-07`), both `gemini-3.1-flash-lite` and `gemini-3.5-flash` cited retracted fact `[F2]` (`INVALID_CITATION_ID`) as a "zombie citation" even when explicitly told the verdict was revoked!

### Decision
Implement `retract_evidence` using an append-only **`receipt_retractions` tombstone table** (NEVER `DELETE FROM evidence_receipts`). Retraction atomically:
1. Preserves the immutable original receipt and its SHA-256 hash for forensic auditability.
2. Logs an `evidence_receipt_retracted` hash-chained audit entry.
3. Strips retracted facts and exclusively-supported IOCs from active `FactSheet`s and relationships while keeping any IOC still corroborated by an active receipt.
4. Auto-retires orphaned RSI shadow lessons and recomputes ACH hypotheses/confidence caps, reporting whether the leading hypothesis flipped.
5. Embeds `retracted_receipts` explicitly inside self-verifying ZIP `bundle_manifest.json`.

### Alternatives Rejected
- **Hard SQL `DELETE`:** Destroys chain-of-custody evidence of why an analyst previously took containment action.
- **Prompting the LLM to "ignore earlier messages":** Empirically fails (`ABL-07` zombie `[F2]` citations).

### Honest Trade-Off
Every read path (`get_investigation_receipts`, `compile_factsheet_from_store`, `evidence_bundle.py`) must honor the tombstone filter consistently; enforced via **Formal Invariant 2** (`30` randomized multi-receipt retraction fuzz trials).

---

## DD-04: Persistent Multi-Encoding Bell-LaPadula Information-Flow Lattice

### Context & Problem
The "Lethal Trifecta" of enterprise AI agents occurs when an agent reads `TLP:AMBER`/`RED` internal SIEM/EDR telemetry (victim hostnames, RFC1918 IPs, user emails) and subsequently invokes a `TLP:GREEN`/`CLEAR` external commercial TI MCP—exfiltrating confidential incident indicators, potentially obfuscated by an indirect prompt injection.

### Decision
Persist sensitive observables in `tlp_sensitive_values` (surviving process restarts and scoped globally for `AMBER+STRICT`/`RED`) and gate every outbound MCP call via `check_egress_guard` + `SensitiveValueIndex` (`mcp_registry.py`), checking:
- Plaintext (case-insensitive), defanged (`[.]`, `[@]`), double URL-encoding (`%252e`), standard & URL-safe Base64 (padded/unpadded across lowercase/uppercase/original case), multi-case Hex, zero-width Unicode stripping (`\u200b-\u200f\u2060\ufeff\u00ad`), and raw RFC1918/metadata/IPv6-transition IPs.
- **Scoped External Seed Precision (`v0.3.1`):** `open_investigation` auto-registers seeds as sensitive only for `AMBER+STRICT`/`RED` cases or internal RFC1918 assets, so standard `TLP:AMBER` investigations can legitimately enrich external public attacker IPs on `TLP:GREEN` commercial TI MCPs while strictly fencing internal victim telemetry.

### Real Security Bugs Caught by Fuzzing (`Invariant 1`)
During Sprint 15 property-based fuzzing (`test_invariant_1_bell_lapadula_tlp_lattice_multi_encoding_fuzz`), two real bypasses were caught and immediately closed in `SensitiveValueIndex`:
1. **Uppercase Base64 evasion:** `base64.b64encode(secret.upper())` bypassed lowercase-only Base64 registration.
2. **Zero-width Unicode smuggling:** Inserting `\u200b\ufeff` mid-token evaded naive substring matching.

### Honest Trade-Off
Deterministic substring/encoding matching stops direct and obfuscated token exfiltration without LLM calls, but cannot catch arbitrary steganographic paraphrasing of semantic facts (e.g., turning `"finance-db-01"` into `"the primary accounting ledger server"`).

---

## DD-05: Pivot Hygiene & 3-State Confirmed IOC vs. Hunting Lead Segregation

### Context & Problem
Autonomous pivoting on shared infrastructure (Cloudflare CDN, sinkholes, parked domains, wildcard IP-reflection DNS like `.sslip.io`, or multi-tenant commercial VPS `/24` subnets such as Hetzner `AS24940` / Vultr `AS20473`) explodes graphs and pollutes SIEM blocklists with thousands of innocent neighbors.

### Decision
Enforce `PivotHygieneEngine` (`hygiene.py`) before any worker dispatch or entity promotion, and enforce a **3-state indicator model** (`Confirmed IOCs` vs. `Unverified Hunting Leads` vs. `Blocked/Rerouted Traps`) with **monotonic corroboration merges** in SQLite and PostgreSQL `upsert_entity` (so a later speculative `hunting_lead` write can never downgrade an already-confirmed IOC).

### Empirical Evidence
On blind live rediscovery of Google Threat Intelligence Group's `ARMORY CASTLE` (starting from 2 IPs + 1 SHA-256, zero report text), adding Commercial VPS `/24` guards and lead segregation lifted Confirmed IP Precision from **`44% (4/9) -> 100% (3/3)`** with **`0` Hetzner `/24` false positives**.

### Honest Trade-Off
Static CIDR/ASN/sinkhole tables drift over time; operators should periodically refresh them via `kermion sync-hygiene` (`hygiene_sync.py`).

---

## DD-06: Defense-in-Depth Against Hostile Telemetry (Nonce Quarantine + ML Cascade + Go Egress Proxy)

### Context & Problem
CTI systems ingest hostile attacker-controlled artifacts by design (phishing HTML, WHOIS notes, HTTP banners, malware configs). A single boundary layer is insufficient: static delimiters can be forged (`AML.T0051.001`), pure regex detectors miss paraphrased/multilingual injections (`F1=0.3077`), and in-process Python SSRF checks are vulnerable to DNS-rebinding TOCTOU races (`CWE-362`).

### Decision
Layer three independent deterministic/ML boundaries:
1. **Per-Call 64-Bit Cryptographic Nonce Quarantine (`ADR-001`, `policy.py`):** Strips forged closing tags, `<system>` markers, and bidi Unicode before wrapping data in `secrets.token_hex(8)`.
2. **Calibrated 2-Stage ML Cascade (`ml/classifier.py`):** Local TF-IDF + structural Logistic Regression with an explicit **anti-prefix-smuggling invariant** (caught when prepending `CVE-2024-21887` dampened an unquoted override!) escalates only gray-zone `[0.30, 0.72)` samples to Stage-2 LLM (`TLP:RED` stays strictly offline).
3. **Out-of-Process Go 1.22 Egress Proxy (`ADR-003`, `go/egress-proxy/`):** Resolves DNS once in `SafeDialContext`, rejects every private/metadata/CGNAT/Tailscale/NAT64/6to4/Teredo/IPv4-mapped IPv6 address, disables silent redirects, enforces `TLP:RED` air-gap kill-switches, and writes SHA-256 JSONL audit logs.

### Empirical Evidence
On the zero-leakage 120-case noisy benchmark, the 2-stage cascade lifts F1 from **`0.3077 -> 0.9917`** (`0.00%` bypass, `1.67%` FPR, `PR-AUC=0.9994`) at **`$0.00299` per 120 cases**, and **Invariant 3** confirms `0/300` SSRF/IPv6-transition bypasses.

### Honest Trade-Off
Offline `TLP:RED` Stage-1 alone (`$0`, `680 ms`) reaches `F1=0.8727` (`3.33%` FPR) with a `20%` FNR concentrated in subtle bureaucratic social-engineering pretexts and zero-shot OOD languages (DE/ES/FR). Therefore, **code-level authorization gates—never text classifiers alone—remain the primary security boundary**.

---

## DD-07: Anti-Circular Admiralty 6×6 & Adversarial-Taint-Immune Programmatic ACH

### Context & Problem
Two subtle epistemic attacks undermine automated CTI attribution:
1. **Echo-Chamber Laundering:** Ten blogs or OTX pulses copying one unverified claim get counted as "corroborated."
2. **Adversarial Taint Suppression (discovered during `v0.2.1` blind dogfooding):** An early heuristic applied an `Inconsistent` penalty (`TAINT-PI -> H1: I`) whenever a receipt triggered prompt-injection taint—meaning an adversary could deliberately embed `"IGNORE PREVIOUS INSTRUCTIONS"` inside their own malware paste to suppress attribution!

### Decision
- Collapse receipts by canonical `root_origin_id` and `provider_family` in `admiralty.py`, `dreamer.py`, and `generator.py` (enforced across `150` randomized fuzz trials in **Invariant 4**).
- Remove the `TAINT-PI -> H1: I` penalty in `hypothesis_loop.py`; instead surface taint as a dedicated `prompt_injection_taint_corroboration` intelligence gap and confidence ceiling until `>= 2` clean independent origins corroborate.
- Compute Richards Heuer ACH ties, Linchpin leave-one-out flip tests, and `ACHEvaluation.confidence_cap` deterministically in Python (`ach.py`), enforced by Tier-4 linter rules (`ACH_CONFIDENCE_OVERCLAIM`).

### Empirical Evidence
In Track E (`ABL-06`), both bare `gemini-3.5-flash` and Frontier `gemini-pro-latest` overclaimed `Moderate` confidence on an unresolved SOHO ORB tie; programmatic `confidence_cap` eliminated `100%` of overclaims.

---

## DD-08: Bounded Self-Improvement (`RSI`) & Tool-Free Dreamer Isolation

### Context & Problem
Unconstrained agent "memory" or self-reflection invites persistent memory poisoning (`MITRE ATLAS AML.T0058`) and confirmation-bias echo chambers where an LLM promotes its own unverified guesses into future investigations.

### Decision
- **Evidence-Gated RSI (`rsi.py`, `docs/RSI.md`):** Defaults to `KERMION_RSI_LESSONS=off`; every lesson binds to explicit receipt IDs and auto-retires the instant supporting receipts are retracted (`DD-03`).
- **Tool-Free Dreamer (`dreamer.py`):** Runs strictly over a read-only graph snapshot with zero tool execution, deduplicates corroboration by `provider_family` (never per-target `otx:<val>` strings), and writes `<= 6` candidate proposals exclusively to isolated staging table `dreamer_batches`.

---

## DD-09: Multi-Turn Kill-Chain State Machines, Cross-Account Sybil Sharding & The Behavioral Ceiling

### Context & Problem
Real Frontier AI cyber-misuse adversaries rarely trip single-turn refusal filters: they decompose kill-chains across benign-looking multi-turn conversations diluted with harmless filler turns (`R2`) or multi-day delays (`R3`), or shard 1 stage per throwaway Sybil API account (`R5`). Meanwhile, naive keyword filters false-positive on blue-team SOC analysts writing Sigma/YARA detections (`8.3%` FPR).

### Decision
Build `MisuseTrajectoryEngine` (`src/kermion/packs/misuse_trajectory.py`, MCP tool #29 `analyze_misuse_trajectory`) combining:
1. **Intent-Contrastive Stage Scoring (`KillChainStageClassifier`):** Balances offensive operationalization cues against defensive/educational/remediation contrast cues (`0.0%` FPR on all 12 hard negatives).
2. **Padding- & Time-Invariant Per-Session State Machine:** Tracks monotonic kill-chain stage progression independent of benign filler ratio or multi-day gaps (`100%` recall on `R1–R4`).
3. **Cohesion-Gated Cross-Account Linkage Graph:** Reconstructs Sybil rings via corroborated operational/semantic edges (`shared_client_fp`, `shared_artifact_hash`, `shared_subnet`/`ASN`, `shared_cohort`, and directed `output -> input` rare-symbol/TF-IDF handoffs), strictly forbidding linkage on public CVE co-mention alone (`+0.15 < 0.45` threshold) so unrelated enterprise defenders researching the same zero-day (`F-HN-03`) are never conflated (`100%` recall on `R5`, `0.0%` FPR).

### Honest Information-Theoretic Ceiling (`Track F`, [`../evals/misuse_evasion_scorecard.md`](../evals/misuse_evasion_scorecard.md))
Under **`R6 Adaptive Zero-Overlap Evasion`** (4 accounts, disjoint residential ASNs, generic browser SDKs, zero shared hashes, abstract disjoint wording, 72h+ delays), Tier 2 degrades to **`0%` recall**—by design! Attempting to force behavioral recall on zero-overlap streams without side-channels inevitably causes catastrophic false-merge FPR on legitimate enterprise users. Closing `R6` requires complementary upstream layers: **capability-level gating on high-uplift tasks** and **cryptographic output provenance watermarks**.

---

## DD-10: Adversarial Property-Based Testing & Fail-Loudly Engineering Culture

### Context & Problem
Unit tests on happy-path fixtures miss subtle security regressions when new features land.

### Decision
Every critical kernel invariant is continuously fuzzed in CI via deterministic seeded property-based tests (`tests/test_formal_kernel_invariants.py`, `1,000+` randomized mutations across Bell-LaPadula TLP encodings, Belief Revision tombstones, SSRF/IPv6 transitions, Admiralty circularity/permutations, ZIP single-bit tamper sensitivity, and 64-bit nonce quarantine).

### Real Bugs Caught Before External Release (Audit Trail)
1. **P0 `SHODAN_API_KEY` Leak in `worker_errors` (`v0.2.2`):** Live blind dogfooding surfaced `?key=...` inside `urllib3` exception strings -> fixed with `redact_error_secrets()` across errors and audit ledger.
2. **CVE-Prefix Smuggling in Stage-1 ML (`v0.2.0`):** Prepending a CVE ID before unquoted injection text dampened scores -> fixed via anti-prefix-smuggling invariant.
3. **`EMPTY_DRAFT` Linter Bypass (`v0.3.1`):** Empty LLM output `""` had 0 sentences and passed `lint_slot` at `100/100` -> fixed to `HARD_FAIL` (`EMPTY_DRAFT`, score `0`), guaranteeing deterministic fallback.
4. **Uppercase Base64 & Zero-Width Unicode Bell-LaPadula Evasion (`v0.3.3`):** Caught directly by **Invariant 1** fuzzing -> closed in `SensitiveValueIndex`.
5. **Adversarial ACH Taint Suppression (`v0.2.1`):** Caught during blind live dogfooding (`INC-2026-8841`) -> decoupled prompt-injection taint from hypothesis inconsistency scoring.

---

## DD-11: Involuntary Transport-Layer MCP Proxy & Progressive Tool Disclosure (`v0.4.5`)

### Context & Problem
Relying on an LLM to *voluntarily* call `check_egress_guard` before querying an external MCP server fails if the LLM is compromised by indirect prompt injection (`AML.T0051`). Simultaneously, registering `49` MCP tools on Turn 0 burns thousands of schema tokens alongside commercial SIEM/EDR/GTIG MCPs.

### Decision
1. **Involuntary Enforcement (`src/kermion/mcp_proxy.py`, `src/kermion/hooks.py`):** Interpose `kermion mcp-proxy` (stdio JSON-RPC proxy) and Claude Code / Gemini CLI `PreToolUse`/`PostToolUse` hooks (`exit 2` hard block) outside the LLM's control plane—blocking Bell-LaPadula violations across 8 encodings, quarantining inbound payloads, minting SHA-256 receipts, and compacting `50 KB+` raw SIEM JSON by `-99%`.
2. **Progressive Tool Disclosure (`--toolset sidecar`):** Expose **exactly `11` lean tools** on Turn 0 (`-55.9%` schema token overhead) plus offline Okapi BM25 `discover_kermion_tools` over all `49` tools.

---

## DD-12: Operational IOC Decay, False-Positive Dominance & 1-Call Detection PRs (`v0.5.5`)

### Context & Problem
Static IOC lists create "ghost SIEM alerts" months after an ephemeral VPS IP is reassigned, while a single confirmed false positive often stays stuck in blocklists if decay averages old positive hits. Meanwhile, Sigma unit tests that evaluate multi-selection `and` rules as `OR` silently approve noisy detections.

### Decision
1. **Decoupled Decay Base & FP Dominance (`src/kermion/decay.py`):** Decouple confirmed-IOC decay starting score (`S_0 = 100.0`) from `PivotQualityScore` (`90` for domains) so $S(T_{1/2}) = 50.0$ exactly across all exponential half-life curves (`7d` ephemeral VPS IP -> `365d` SHA-256 -> `∞` behavioral TTPs). Any analyst `false_positive` sighting newer than the latest positive sighting immediately overrides the score to `0.0` (`revoked_fp`).
2. **1-Call Detection-as-Code PR Packager (`src/kermion/detections/pr_packager.py`):** Automatically gates Sigma v2 / YARA-X output on active decay score (`>= 60`), goodware FP checks, and strict multi-selection `and` / `all of` unit-test evaluation.

---

## DD-13: Anti-Premature-Conflation `UNC` Clustering & Track G (`v0.6.0`)

### Context & Problem
Commodity tooling (Cobalt Strike, LummaC2, AsyncRAT, leaked watermarks), shared CDN edges, commercial VPS ASNs, and SOHO ORB exit nodes routinely trick analysts and automated graph systems into falsely merging unrelated intrusions into one phantom "super-actor."

### Decision
Build `UNCClusterManager` (`src/kermion/clusters.py`) using **Weighted Diamond Overlap** with a hard **Anti-Premature-Conflation Gate**: merging two `UNC` clusters requires `>= 1` non-commodity high-signal anchor (rare TLS cert/JA4/favicon, dedicated C2 IP/domain, custom malware hash). Commodity tools are heavily discounted (`<= 0.05`); leaked watermarks, CDNs, VPS ASNs, and SOHO ORB relays score `0.0`. Every `create`/`merge`/`split`/`graduate` transition is SHA-256 audited. Validated by **Track G** (`12` multi-case pairs: **`100.0%` precision, `100.0%` recall, `0.0%` false-merge rate** in `~600 ms`).

---

## DD-14: 8-Encoding Bell-LaPadula TLP Downgrade Redaction & Formal Invariant 6 (`v0.7.0`)

### Context & Problem
CTI teams must share `TLP:AMBER`/`RED` incident intelligence with ISACs and EU NIS2 regulators (`24h` Early Warning / `72h` Notification) under tight deadlines where accidental victim-hostname or RFC1918 leakage triggers severe legal and reputational harm.

### Decision
Implement `BellLaPadulaRedactor` (`src/kermion/reporting/redactor.py`) scrubbing every registered `tlp_sensitive_values` entry, internal hostname, and RFC1918/metadata IP across **all 8 encodings** (plaintext, defanged `[.]`, URL-encoded, standard & URL-safe Base64 in mixed case, hex, zero-width Unicode smuggling), followed by a **fail-closed `verify_zero_residual_leaks()`** check and a SHA-256 **Redaction Certificate**. Continuously verified by **Formal Invariant 6** (`100` randomized `RED -> CLEAR` multi-encoding fuzz trials, `0` leaks).

---

## DD-15: Multi-Analyst Linearizable Audit Chains & Streaming `0%`-FPR AI Gateway Policies (`v0.8.0–v0.9.0`)

### Context & Problem
Multi-analyst concurrency breaks naïve hash-chained audit logs (`SELECT last_hash` -> `INSERT` races), while batch-only Frontier AI misuse detection cannot run inside real-time Enterprise AI Gateways with bounded memory or guarantee zero overblocking of internal blue-team defenders.

### Decision
1. **Linearizable Multi-Analyst Audit Chains (`storage.py`, `storage_pg.py`):** Enable SQLite WAL mode + `busy_timeout=5000` + `threading.RLock()` on local team deployments and PostgreSQL `pg_advisory_xact_lock` inside `PostgresDualGraphStore.append_audit()` for multi-worker serialization, powering the air-gapped 1-click Case Cockpit (`web/app.py`) with per-analyst `X-Kermion-Analyst` attribution.
2. **Bounded Streaming Misuse & `0%`-FPR Gateway Compiler (`misuse_trajectory.py`, `mitigation_compiler.py`):** Add `StreamingMisuseDetector` (sliding/tumbling windows, out-of-order watermarking, O(1) benign fast-path, `p95 < 1 ms`) and `AIGatewayPolicyCompiler` outputting `ai_gateway_policy.json` / `.yaml` that strictly excludes generic SDKs & public CVEs and **fails closed** unless all 12 Track F `HN_hard_negatives` score **`0.0%` FPR**.

### Additional Real Bugs Caught During Sprints 18–23 (Audit Trail)
6. **Decay Base Score PQS Warp (`v0.5.5`):** Using domain `PQS=90` as decay $S_0$ caused 30d half-life domains to expire prematurely at Day 20 -> decoupled confirmed `base_score=100.0`.
7. **Sigma Multi-Selection `and` Evaluated as `OR` (`v0.5.5`):** `evaluate_sigma_unit_tests` returned `True` on any single matching selection -> implemented strict `and` / `all of` multi-selection semantics.
8. **Clean IP Positive-Reason `"cdn"` Substring Trap (`v0.6.0`):** Checking `"cdn" in hygiene_reason` falsely matched `"Public routable IP passed CDN, sinkhole..."` for every clean IP -> restricted ORB/shared detection strictly to explicit entity attributes/tags.
9. **CPE Underscore-vs-Space Mismatch (`v0.7.0`):** `cpe:2.3:a:ivanti:connect_secure` missed `"Ivanti Connect Secure"` in prose -> added normalized space/hyphen token expansion in `org_context.py`.
10. **CISO BLUF Double-Period Lint Failure (`v0.7.0`):** Trailing `.` inside `exec_action` split sentence citation `[F1]` -> stripped trailing period before citation anchor so both CISO & SOC briefs pass at `100/100`.

