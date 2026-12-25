# Kermion Product Research & Strategic Roadmap (`v0.4.0 → v1.0.0`)

**Updated:** 2026-12-26 · **Release:** `v1.0.0` — All 5 Strategic Goals Shipped (`49` MCP tools · `11`-tool Sidecar, `147/147` tests, 7 eval tracks `A–G`, 6 Formal Invariants, Team Mode Cockpit, Streaming `0%`-FPR AI Gateway Policy Compiler & 9-Stage Offline Enterprise Demo)  
**Product Thesis:** Enterprise and vendor CTI analysts already own Frontier LLM subscriptions (**Claude Code Enterprise**, **Gemini CLI**, **Cursor**) and internal/commercial MCP servers (**GTIG/VirusTotal Enterprise**, **Splunk/BigQuery/Sentinel SIEM**, **CrowdStrike/Defender EDR**, **OpenCTI**, **MISP**). Kermion is **not** another noisy SIEM or fragile free-OSINT scraper—it is the **semi-autonomous cognitive investigation kernel & mandatory security sidecar** layered *on top* of the analyst's existing LLM + MCP stack.

---

## 1. Empirical Pain Points of Vendor & Internal Enterprise CTI Analysts (2025–2026)

Synthesized from the **SANS CTI Surveys (2025–2026)**, vendor CTI tracking workflows (**Mandiant/GTIG**, **CrowdStrike**, **Palo Alto Unit 42**, **ESET**), **OpenCTI / MISP** operational post-mortems, and **Claude Code / MCP in Production SOC** audits:

| # | Practitioner Pain Point | Observed Operational Impact | Kermion `v0.3.3` Status | **Remaining Production Gap** |
| :--- | :--- | :--- | :--- | :--- |
| **P1** | **MCP Tool Overload & Context Bloat** | Mounting GTI + OpenCTI + MISP + SIEM MCPs burns `30k–70k` tokens before Prompt 1; raw 40KB JSON tool outputs dilute LLM attention and trigger parameter hallucinations. | Track E proves compact FactSheets cut output-phase tokens by `~45%`. | **Kermion itself dumps all `29` tool schemas upfront** and does not yet intercept/compact raw responses returned by *other* commercial MCPs. |
| **P2** | **Voluntary vs. Involuntary Guardrails ("Agentjacking")** | Indirect prompt injections (`AML.T0051.001`) or long-context drift make an agent *skip* optional safety checks and exfiltrate `TLP:AMBER/RED` internal telemetry to external MCPs. | `check_egress_guard` + multi-encoding Bell-LaPadula passes `200/200` fuzz trials **when called**. | **Advisory only:** if the host LLM forgets or is hijacked into skipping `check_egress_guard`, Kermion cannot block an outbound call to another MCP server. |
| **P3** | **Transient Chat State & Shift Handoff Loss** | Claude Code / Gemini CLI chats expire or compact; analysts lose open PIRs, hypotheses, dead ends, and next falsifying pivots between shifts or teammates. | Dual-Graph persists cases (`list_investigations`, `get_factsheet`). | **No 1-call State Capsule (`resume_investigation`)** or shift handoff notes summarizing open PIRs, ACH margin, traps, and exact next pivot in `<1.5k` tokens. |
| **P4** | **IOC Staleness, Ghost Alerts & "Run-Both" TIP Friction** | Static IOCs rot within days (reassigned VPS/cloud IPs -> SIEM false positives); teams running both MISP (tactical) and OpenCTI (STIX 2.1 graph) lose context syncing manually. | Exports static STIX 2.1 JSON; separates Confirmed IOCs vs. Hunting Leads. | **No IOC Decay / `valid_until` / Sighting lifecycle** and **no live/file bidirectional OpenCTI & MISP sync** respecting decay scores and warninglists. |
| **P5** | **Vendor Attribution Churn (`UNC` → `APT/FIN`) & "Vendor Babel"** | Frontline vendor researchers live inside fluid `UNC` clusters (merge/split/graduate over months) while fighting commodity tooling convergence (Cobalt Strike/IABs) and vendor naming silos. | Has `SemanticCampaignClusterer`, `AliasResolver`, `find_silent_overlaps`. | **No first-class `UNC` Cluster Lifecycle** (multi-case Diamond overlap scoring, audited `merge`/`split`/`graduate` diffs, anti-premature-conflation gates). |
| **P6** | **The CISO "Value-Influence Gap" & Fire-Drill RFIs** | `91%` of CISOs value CTI, yet only `26%` say it drives strategic decisions (SANS); analysts get crushed by vague Slack RFIs (*"Are we exposed to this new APT?"*). | `org_context.py`, `rfi.py`, and 6 report archetypes exist as Python modules. | **Not wired into Sidecar MCP:** no 1-call `triage_rfi_against_org` mapping case CVEs/TTPs to the Org Digital Twin + dual CISO/SOC briefs in house style. |
| **P7** | **Regulatory & Sharing Friction (`55%` lack sharing rules)** | Analysts hesitate to share internal `TLP:AMBER` incidents with ISACs, partners, or NIS2 regulators for fear of leaking victim hostnames, RFC1918 IPs, or customer names. | Persistent Bell-LaPadula sensitive value registry (`tlp_sensitive_values`). | **No automated TLP Downgrade / Sanitized Export Engine** (`AMBER -> GREEN/CLEAR` bundle redaction + NIS2 24h/72h structured export). |
| **P8** | **Day-1 Adoption Friction** | Configuring MCP JSON, system rules, custom report templates, and org profiles manually takes too long for a 3-person CTI team (`44%` cite lack of time as #1 blocker). | Has `CLAUDE.md`, `GEMINI.md`, `SKILL.md`, `style_extractor.py`, `web/app.py`. | **No 1-command `kermion init`** installer for Claude Code / Gemini CLI / Cursor + hooks + style onboarding + live interactive Case Cockpit. |

---

## 2. Strategic Product Goals & Execution Tracks (`v0.4.0 → v1.0.0`)

Each goal maps directly to one or more practitioner pain points above and keeps Kermion **strictly complementary** to an analyst's existing LLM subscription and commercial MCP stack.

### Goal 1 (`v0.4.0` · Sprint 16 — COMPLETED): Zero-Friction Involuntary Sidecar & Anti-Bloat Architecture
*Solves **P1 (MCP Tool Overload / Context Bloat)**, **P2 (Advisory Guardrails)**, **P3 (Session/Shift Loss)**, and **P8 (Day-1 Onboarding)**.*

1. **`CF-081` — Transparent MCP Security & Compaction Proxy (`kermion mcp-proxy`) + Native Host Hooks:**
   - Lightweight stdio/HTTP MCP proxy sitting transparently between **Claude Code / Gemini CLI** and the user's external commercial MCP servers (plus copy-pasteable `PreToolUse` / `PostToolUse` hooks for Claude Code).
   - **Involuntary Bell-LaPadula Enforcement:** blocks lower-TLP external calls containing sensitive tokens *even if the LLM is prompt-injected and skips Kermion tools*.
   - **Automatic Response Quarantine & Compaction:** runs Stage-1 ML prompt-injection quarantine, mints immutable SHA-256 `EvidenceReceipt`s automatically, and compacts bloated `40KB+` raw GTIG/MISP/Splunk JSON responses into crisp `<1.5KB` receipt-backed summaries before they pollute LLM context.
2. **`CF-082` — Progressive Tool Disclosure (`--toolset`) & 1-Command Onboarding (`kermion init`):**
   - Add `--toolset sidecar|cti|frontier-ai|full` to `python -m kermion.mcp_server`: default `--toolset sidecar` exposes only **9 high-signal tools** (cutting Turn-0 schema tax by `~70%`), with dynamic tool discovery for specialized modules.
   - Add `kermion init --client claude-code|gemini-cli|cursor` generating MCP config, host hooks, starter `org_profile.yaml`, and optional house-style extraction from the user's own `.md`/`.docx` reports.
3. **`CF-083` — Cross-Session State Capsule & Shift Handoff (`resume_investigation` + `add_handoff_note`):**
   - Single-call MCP tool returning a deterministic `<1.5k`-token **Investigation State Capsule**: answered vs. open PIRs, current ACH leader/margin/Linchpins, top 3 falsifying next queries, retracted traps, and teammate shift-handoff notes—eliminating cross-chat amnesia.

**Exit Criteria (`v0.4.0`):** Track G Proxy/Hook Bypass Stress-Test proves `0%` exfil even when the simulated host LLM is actively hijacked and ignores `CLAUDE.md`; Turn-0 MCP schema footprint reduced by `>= 65%`; 40KB commercial MCP response compacted by `>= 80%` with zero loss of verifiable `[F#]` provenance.

---

### Goal 2A (`v0.5.0` · Sprint 17 — COMPLETED): Universal Telemetry Ingestion Engine & Class-Level Tradecraft Playbooks
*Core Principle: Threat intelligence is only as strong as the telemetry it can ingest. Instead of 30 brittle bespoke parsers or 80 fast-rotting per-family blog essays, Kermion pairs an out-of-core DuckDB SQL triage engine + 6 canonical industry-standard adapters with evergreen Class-Level Investigation Playbooks and a freshness-tracked MACO Malware Family Registry.*

1. **`CF-096` — Out-of-Core DuckDB Universal Telemetry Triage (`inspect_telemetry_dump` + read-only `query_telemetry_dump`):**
   - Inspect schemas and execute strictly read-only SQL aggregations over arbitrarily large `.jsonl`, `.ndjson`, `.json`, `.csv`, `.tsv`, `.parquet`, `.sqlite`, and `.gz` dumps (Splunk/Sentinel/BigQuery/SQL exports) without blowing RAM or LLM context—with optional one-call ingestion of top anomalies into Dual-Graph as SHA-256 receipts.
2. **`CF-097` — 6 Canonical Auto-Detecting Security Telemetry Adapters (`src/kermion/telemetry/universal_ingest.py`):**
   - Auto-detects format by content/schema and normalizes into Kermion Dual-Graph entities, relationships, facts, and SHA-256 receipts across:
     1. **Endpoint (`Sysmon / EVTX / OCSF 1007 / ECS JSONL`):** process lineage, encoded PowerShell/LOLBins/ClickFix execution, credential access, outbound C2 sockets.
     2. **Network (`Zeek conn/dns/ssl/http + Suricata EVE JSON / OCSF 4001/4003/2004`):** JA3/JA4/SNI/TLS certs, high-entropy DGA/NXDOMAIN DNS, IDS alerts.
     3. **Cloud & Identity (`AWS CloudTrail / GCP Audit / M365 Entra ID / OCSF 3001/6003`):** IAM escalation, IMDS SSRF, unauthorized security-group changes, OAuth consent abuse.
     4. **Malware Configs & Sandboxes (`CCCS MACO` + `CAPEv2 / Triage / ANY.RUN` JSON):** `family`, `campaign_id`, `mutex`, `http`/`tcp` C2s, `encryption` keys, `inject_exe`, Telegram/Discord/on-chain C2 markers.
     5. **Phishing Email (`.eml` / MIME RFC 5322):** full `Received` hop chain, SPF/DKIM/DMARC auth headers, Reply-To spoofing, ClickFix/FakeCAPTCHA lure detection, attachment SHA-256.
     6. **TIP Interchange (`STIX 2.1 Bundle` + `MISP Event JSON`):** lossless Dual-Graph ingestion with TLP & Admiralty mapping.
3. **`CF-098` — Evergreen Class-Level Investigation Playbooks (`src/kermion/tradecraft.py`):**
   - Structured, machine-executable CTI tradecraft playbooks (decision trees, required telemetry schemas, high-signal pivot hierarchy, trap warnings, falsification checklists, starter ACH hypotheses, expected detections) starting with the 4 highest-demand classes: **`infostealer_ecosystem`**, **`rat_and_c2_frameworks`**, **`aitm_identity_phishing`**, and **`edge_appliance_nday_apt`** (expanding to Ransomware/IAB, Supply-Chain, Cloud/SaaS, and Frontier AI in `v0.5.5`).
4. **`CF-099` — Living Malware Family & MACO Config Registry (`src/kermion/playbooks_data/malware_registry.json`):**
   - Data-driven 2024–2026 family profiles (LummaC2 post-May-2025 takedown, Vidar 2.0 pure-C AppBound bypass, Stealc, Rhadamanthys, ACR/Amatera EtherHiding on-chain C2, RedLine/Meta, AsyncRAT, Remcos, Cobalt Strike watermarks, Sliver, Havoc, Evilginx3, Tycoon2FA) with mandatory `last_verified_utc` freshness gates (`STALE_INTEL_WARNING` when >180 days old!).

**Exit Criteria (`v0.5.0`):** Every adapter validated on realistic open-source schema fixtures (OTRF Mordor Sysmon, Zeek/Suricata EVE, Stratus CloudTrail, CCCS MACO configs, RFC 5322 `.eml`, MISP/STIX); read-only SQL guard blocks 100% of write/exfil SQL keywords (`COPY`, `ATTACH`, `LOAD`, `DROP`, `INSERT`); all 4 class playbooks + 13 malware families exposed over MCP + CLI.

---

### Goal 2B (`v0.5.5` · Sprint 18 — COMPLETED): Operational IOC Decay, Live TIP Bridge, Detection-as-Code Handoff & All 8 Evergreen Class Playbooks
*Solves **P4 (IOC Staleness, Ghost SIEM Alerts & OpenCTI/MISP Fragmentation)**.*

1. **`CF-084` — Deterministic IOC Decay, Aging & Sighting Engine (`src/kermion/decay.py`):**
   - Type-specific decay curves (IPv4 `14d` half-life, ephemeral VPS IP `7d`, Domain `30d`, URL `7d`, SHA-256 `365d`, ATT&CK/ATLAS TTP `infinite` / no decay), auto-computed `valid_until`, positive-sighting TTL refresh, and instant revocation on analyst false-positive sighting.
   - Decay-gated SIEM export (`active_only=True, min_score=60`) so stale IPs automatically drop out of firewall/SIEM blocklists without erasing historical hunting lineage.
2. **`CF-085` — Bidirectional OpenCTI & MISP Integration (`src/kermion/integrations/`):**
   - **Pull (Read-Only Enrich):** import OpenCTI STIX 2.1 bundles / GraphQL subgraphs and MISP JSON events straight into Dual-Graph as SHA-256 receipts (`admiralty_reliability` mapped per feed).
   - **Push (Hygiene & Decay Gated):** export Kermion cases back to OpenCTI STIX 2.1 or MISP Event JSON with `valid_until`, decay scores, TLP markings, and MISP Warninglist safety checks so polluted traps never reach production TIPs.
3. **`CF-086` — Detection-as-Code & Hunting Handoff Compiler (MCP + CLI):**
   - Expose Kermion's existing Sigma v2 validator (`pySigma`), YARA-X goodware FP gate, 3D DeTT&CT Coverage Gap mapper, and PEAK/TaHiTI Hunt Card generator as 1-call Sidecar MCP deliverables (`export_detection_pr_bundle`) producing ready-to-merge PR packs (`Sigma + KQL/SPL + positive/negative test fixtures + Hunt Card`).

**Exit Criteria (`v0.5.5`):** Offline contract + round-trip tests verify decay curves (`IP` expires, `TTP` persists, FP sighting revokes immediately), OpenCTI/MISP bidirectional lossless round-trips, zero-FP Sigma/YARA Detection PR packages, and all 8 evergreen threat-class playbooks.

---

### Goal 3 (`v0.6.0` · Sprints 19 — COMPLETED): Vendor-Grade `UNC` Intrusion-Set Lifecycle & Living Dossiers
*Solves **P5 (Vendor Attribution Churn, Diamond Scaling & Vendor Babel)**.*

1. **`CF-087` — First-Class `UNC` Cluster Lifecycle (`src/kermion/clusters.py` + MCP tools):**
   - Create and maintain living **Intrusion-Set Clusters (`UNC-xxxx`)** spanning multiple investigations across months.
   - **Weighted Diamond Overlap Scoring:** scores cross-case overlaps across Infrastructure (high weight on rare certs/JARM/ASNs, zero weight on Cloudflare/VPS), Capability (malware family/hashes/configs, discounted for commodity Cobalt Strike), Victimology, and TTP sequences—blocking premature conflation!
   - **Audited Lifecycle Transitions:** `propose_cluster_merge`, `split_cluster`, and `graduate_cluster` (`UNC -> APT/FIN`) recording immutable SHA-256 rationale receipts in `audit_ledger`.
2. **`CF-088` — Expanded Vendor-Babel Canonical Alias Graph (`aliases.py`):**
   - Cross-vendor translation matrix covering **GTIG/Mandiant (`UNC`/`APT`/`FIN`) ↔ Microsoft (`Storm`/`Typhoon`/`Blizzard`) ↔ CrowdStrike (`Spider`/`Bear`/`Panda`) ↔ Unit 42 ↔ ESET ↔ MITRE ATT&CK**, preserving distinct vendor scope notes (preventing lossy synonym flattening).
3. **`CF-089` — Living Actor Profile Semantic Diffing (`diff_cluster_profile`):**
   - "Git Diff for Threat Actors": computes exact deltas between dossier snapshots (new hosting ASNs, retired C2 certs, newly adopted ATT&CK/ATLAS TTPs, target sector shifts) with `[F#]` provenance links.

**Exit Criteria (`v0.6.0`):** Multi-case synthetic vendor tracking benchmark (`Track G`) proves `100%` precision on valid `UNC` merges and `0%` false merges on shared commodity loaders (Cobalt Strike/Lumma).

---

### Goal 4 (`v0.7.0` · Sprint 20 — COMPLETED): Closing the CISO "Value-Influence Gap", RFI Automation & Safe Sharing
*Solves **P6 (Executive Impact & Fire-Drill RFIs)** and **P7 (TLP/NIS2 Sharing Friction)**.*

1. **`CF-090` — Sidecar RFI Intake & Org Digital Twin Exposure Engine (`triage_rfi_against_org`):**
   - Wire `OrgContextProfile` (CPE/SBOM, corporate ASNs, cloud/SaaS dependencies, crown jewels, PIRs, DeTT&CT detection coverage) directly into Sidecar MCP.
   - Converts vague Slack/executive RFIs (*"Does UNC6201 / CVE-2026-xxxx affect us?"*) into structured PIRs, deterministic **Exposure Verdict (`EXPOSED | PARTIAL | NOT_EXPOSED | UNKNOWN`)**, SSVC Urgency, and detection blind spots.
2. **`CF-091` — Dual-Audience Synchronized Deliverables & House-Style Onboarding:**
   - From a single verified `[F#]` FactSheet, generate simultaneously: (a) a **1-page CISO Risk-Decision Brief** (business impact, concrete action, deadline, zero raw IOC noise), and (b) a **Technical SOC/IR Brief**, automatically linted against the team's extracted house `StyleProfile`.
3. **`CF-092` — Bell-LaPadula TLP Downgrade & Regulatory Sharing Redactor (`export_sanitized_share_bundle`):**
   - Deterministically sanitizes an internal `TLP:AMBER` / `AMBER+STRICT` investigation down to a shareable `TLP:GREEN` / `CLEAR` ISAC or **NIS2 (24h Early Warning / 72h Incident Notification)** bundle—automatically redacting every registered `tlp_sensitive_values` entry (victim hostnames, internal IPs, customer names, internal ticket IDs) with a cryptographic Redaction Certificate.

**Exit Criteria (`v0.7.0`):** Formal property-based redaction invariant proves `0` victim-token leaks across all 8 encodings when downgrading `AMBER -> CLEAR` bundles.

---

### Goal 5 (`v0.8.0 → v1.0.0` · Sprints 21–23): Team Scale, Interactive Case Cockpit & Frontier AI v2 — **COMPLETED (`v1.0.0`)**
*Solves **Enterprise Multi-Analyst Collaboration** and cements **Frontier AI Threat Intelligence Leadership**.*

1. **`CF-093` — Multi-Analyst PostgreSQL 16 Team Mode & Interactive Case Cockpit (`COMPLETED in v0.8.0`):**
   - Live Dockerized PostgreSQL 16 integration & concurrency stress test in CI; per-analyst identity attribution in `audit_ledger`; upgraded local **Case Cockpit UI** (`web/app.py`) letting analysts inspect the live Dual-Graph alongside Claude Code / Gemini CLI with 1-click **Approve Dreamer Proposal**, **Retract Receipt**, **Verify ACH Flip-Test**, and **Export Bundle** buttons.
2. **`CF-094` — Streaming Frontier AI Misuse & Enterprise AI Gateway Policy Compiler (`COMPLETED in v0.9.0`):**
   - Sliding/tumbling windowed streaming mode for `MisuseTrajectoryEngine` + `DuckDBTelemetryHunter`, plus closed-loop mitigation export directly into enterprise AI Gateway guardrail configs (rate limits, stateful capability gates, Sybil watchlist feeds).
3. **`CF-095` — Public `v1.0.0` Practitioner Release (`COMPLETED in v1.0.0`):**
   - End-to-end anonymized enterprise demo workflow (`examples/enterprise_sidecar_demo.py`, `docs/ENTERPRISE_DEMO.md`), community playbook validation guide (`docs/CONTRIBUTING_PACKS.md`, closing `CF-068`), and full benchmark suite (`Tracks A–G + 6 Formal Invariants`).

---

## 3. Explicit Anti-Goals (What Kermion Refuses to Become)

To remain the sharpest possible cognitive & security companion to an analyst's existing LLM subscription, Kermion explicitly **rejects**:
1. **Building another monolithic SIEM / SOAR / ticketing platform** — integrate with Splunk/Sentinel/BigQuery/OpenCTI/MISP via MCP and clean exports instead of duplicating them.
2. **Chasing 50 brittle free-tier OSINT scrapers** — maintain a small keyless passive core for zero-setup demos, while prioritizing commercial/internal Bring-Your-Own-MCP interoperability.
3. **Opaque "100% autonomous black-box AI reports"** — every claim stays receipt-grounded (`[F#]`), linted, and reviewable with human-in-the-loop gates on containment and attribution.
4. **Unverified marketing claims** — every new capability ships with an honest, reproducible quantitative eval track (including failure autopsies and information-theoretic ceilings).
