# Kermion (ARTEX for CTI) — Roadmap & Feature Board

**Updated:** 2026-12-24  
**Progress:** `86/99` done (`86.9%`) · `In Progress`: 0 · `Next Up`: 0 · `Planned`: 3 · `Idea`: 10  
**Visual Dashboard:** open `roadmap/dashboard.html` in any browser (auto-generated from `roadmap/backlog.json`).

---

## Progress by Phase

| Phase | Done | In Progress | Next Up | Planned / Idea | Total | Completion |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **Phase 0** | 25 | 0 | 0 | 0 | 25 | **100%** |
| **MVP v0.1** | 15 | 0 | 0 | 0 | 15 | **100%** |
| **v0.5** | 23 | 0 | 0 | 5 | 28 | **82%** |
| **v1.0** | 4 | 0 | 0 | 8 | 12 | **33%** |

## Epics Overview

### E01 · Dual-Graph Core & Planner-Worker Engine (`8/8` done)
*ARTEX-style PostgreSQL 16 Dual-Graph, event-driven Planner-Worker loop, Active-SLAM frontier, HITL Hints & Pause/Resume.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-001` | `done` | Phase 0 | `P0` | PostgreSQL 16 Dual-Graph SQL Schema (bi-temporal + CIDR GiST + audit ledger) | `sql/schema_postgres.sql` |
| `CF-002` | `done` | Phase 0 | `P0` | Zero-setup SQLite Dual-Graph Store + deterministic entity deduplication | `src/kermion/storage.py` |
| `CF-003` | `done` | Phase 0 | `P0` | Event-driven Planner-Worker loop with Active-SLAM frontier & budgets | `src/kermion/engine.py` |
| `CF-004` | `done` | Phase 0 | `P0` | HITL Steering: Pause/Resume & mid-flight Analyst Hints | `src/kermion/engine.py` |
| `CF-005` | `done` | Phase 0 | `P1` | Cross-Campaign Silent Overlap discovery (institutional graph memory) | `src/kermion/storage.py` |
| `CF-006` | `done` | MVP v0.1 | `P0` | PostgreSQL 16 full DualGraphStore parity adapter (psycopg3) + unified 3-service Docker Compose stack (Postgres 16 + Go Egress Proxy + Kermion) | `src/kermion/storage_pg.py + docker-compose.yml` |
| `CF-007` | `done` | MVP v0.1 | `P0` | LLM Router (LiteLLM + Ollama/vLLM + Anthropic/OpenAI/DeepSeek) with FinOps token budgets | `src/kermion/llm.py` |
| `CF-083` | `done` | v0.4 | `P0` | Cross-Session State Capsule & Shift Handoff (resume_investigation <1.5k-token brief + secret-scrubbed add_handoff_note for multi-chat & teammate continuity) | `src/kermion/sidecar.py + src/kermion/policy.py` |

### E02 · Pivot Hygiene & Infrastructure Hunting (`7/10` done)
*Anti-Explosion Kernel (CDN, Sinkhole, Parking, Shared Hosting, Metadata), Origin IP Unwrap, JA4+/JARM/Favicon, C2/Stealer/AiTM/ORB/LOTS.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-008` | `done` | Phase 0 | `P0` | Pivot Hygiene Engine (CDN, RFC1918/metadata, Sinkhole, Parking, Shared Hosting, Bulk CA + MISP warninglists) | `src/kermion/hygiene.py` |
| `CF-009` | `done` | Phase 0 | `P0` | Tier-0 Keyless Passive Connectors (InternetDB, crt.sh, RDAP, RIPEstat, DoH, urlscan, FIRST EPSS) | `src/kermion/connectors/keyless_osint.py` |
| `CF-010` | `done` | MVP v0.1 | `P1` | Automated live sync for Cloudflare/Fastly/AWS/GCP/Azure CIDRs + MISP warninglists + bgp.tools tables | `src/kermion/hygiene_sync.py` |
| `CF-011` | `done` | MVP v0.1 | `P1` | 5-Signal Origin IP Unwrap orchestrator behind Cloudflare/CDNs (CT SANs, pDNS, SPF/MX, Favicon mmh3, Cert Serial) | `src/kermion/pivots/origin_unwrap.py` |
| `CF-012` | `done` | MVP v0.1 | `P1` | Tier-1 Free-Key Connectors (Abuse.ch unified Auth-Key, urlscan free key, ransomware.live PRO, OTX, NVD) | `src/kermion/connectors/` |
| `CF-013` | `planned` | v0.5 | `P2` | JA4+ Suite (JA4/JA4S/JA4X/JA4H/JA4T), JARM, HASSH & SSH Host Key clustering | `src/kermion/pivots/fingerprints.py` |
| `CF-014` | `done` | v0.5 | `P1` | C2 / Stealer Panel / AiTM (Evilginx/Tycoon2FA/Salty2FA) / ClickFix / ORB / LOTS fingerprinting profiles | `src/kermion/pivots/fingerprints.py` |
| `CF-015` | `idea` | v0.5 | `P2` | Lookalike / Typosquat / Homoglyph Brand Hunting (dnstwist + CertStream + screenshot pHash) | `src/kermion/pivots/brand_hunt.py` |
| `CF-016` | `idea` | v0.5 | `P3` | Open Directory (Index of /) staging payload harvester via HITL Active Gate | `src/kermion/pivots/open_dir.py` |
| `CF-084` | `done` | v0.5.5 | `P0` | Deterministic IOC Decay, Aging & Sighting Engine (type-specific half-lives, valid_until TTL, positive sighting refresh, FP instant revocation & decay-filtered SIEM watchlist export) | `src/kermion/decay.py` |

### E03 · OPSEC, TLP 2.0, Prompt-Injection & Audit Ledger (`7/7` done)
*Hard-coded TLP/PAP routing, CaMeL untrusted-data quarantine, cross-server exfil prevention, SHA-256 hash-chained audit ledger.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-017` | `done` | Phase 0 | `P0` | Hard TLP 2.0 + Passive-First Policy Engine (TLP:RED local-only kill-switch) | `src/kermion/policy.py` |
| `CF-018` | `done` | Phase 0 | `P0` | CaMeL-inspired Untrusted Text Quarantine & Indirect Prompt-Injection Scanner | `src/kermion/policy.py` |
| `CF-019` | `done` | Phase 0 | `P0` | SHA-256 Hash-Chained Tamper-Evident Audit Ledger + CLI audit-verify | `src/kermion/storage.py` |
| `CF-020` | `done` | Phase 0 | `P0` | Cross-Server Exfiltration Guardrail (TLP Lattice + SensitiveValueIndex + Lethal Trifecta Gate) | `src/kermion/mcp_registry.py` |
| `CF-021` | `done` | v0.5 | `P1` | Production Go Egress Proxy Sidecar (dial-time anti-DNS-rebinding SSRF guard for metadata/RFC1918/CGNAT/NAT64/6to4, TLP:RED air-gap kill-switch, domain allowlist & SHA-256 JSONL audit log) | `go/egress-proxy/` |
| `CF-080` | `done` | v0.3 | `P0` | Formal Adversarial Property-Based Kernel Invariant Suite (1,000+ randomized fuzz trials across 5 security/epistemic invariants) & Staff-Grade docs/DESIGN_DECISIONS.md | `tests/test_formal_kernel_invariants.py + docs/DESIGN_DECISIONS.md` |
| `CF-092` | `done` | v0.7 | `P0` | Bell-LaPadula TLP Downgrade & Regulatory Sharing Redactor (AMBER -> GREEN/CLEAR ISAC & NIS2 24h/72h sanitized export with Redaction Certificate) | `src/kermion/reporting/redactor.py` |

### E04 · Pluggable External MCP Integration (`7/7` done)
*Zero-friction Claude/Cursor/VS Code compatible MCP registry for internal vendor & public MCP servers with TLP caps, pinning & SHA-256 receipts.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-022` | `done` | Phase 0 | `P0` | Copy-Paste Compatible MCP Server Registry (Claude/Cursor/VS Code mcpServers JSON/YAML + CTI governance overlay) | `src/kermion/mcp_registry.py` |
| `CF-023` | `done` | Phase 0 | `P0` | MCP Security Layer: Plaintext Secret Linter, Full-Manifest Tool Pinning (.kermion/mcp.lock.json), Tool Poisoning Scanner | `src/kermion/mcp_registry.py` |
| `CF-024` | `done` | Phase 0 | `P0` | Universal MCP Evidence Adapter (CallToolResult -> SHA-256 EvidenceReceipt + 3-tier Dual-Graph extraction) | `src/kermion/mcp_registry.py` |
| `CF-025` | `done` | MVP v0.1 | `P0` | Live Async MCP Transport Runtime (stdio w/ minimal env + Streamable HTTP + mTLS/Corp CA + OAuth2 M2M SEP-1046) | `src/kermion/mcp_transport.py` |
| `CF-077` | `done` | v0.3 | `P0` | Bring-Your-Own-MCP Sidecar Kernel (--sidecar-only, open_investigation, record_evidence, multi-encoding Bell-LaPadula check_egress_guard, non-monotonic retract_evidence tombstones, get_factsheet) | `src/kermion/sidecar.py + src/kermion/mcp_server.py` |
| `CF-081` | `done` | v0.4 | `P0` | Transparent MCP Security & Compaction Proxy (kermion mcp-proxy) + Claude Code / Gemini CLI PreToolUse & PostToolUse Hooks (involuntary Bell-LaPadula egress guard, auto ML quarantine, auto SHA-256 receipts & JSON bloat compaction) | `src/kermion/mcp_proxy.py + src/kermion/cli.py` |
| `CF-082` | `done` | v0.4 | `P0` | Progressive MCP Tool Disclosure (--toolset sidecar|cti|frontier-ai|full + Okapi BM25 discover_kermion_tools) & 1-Command Onboarding (kermion init for Claude Code, Gemini CLI & Cursor) | `src/kermion/mcp_server.py + src/kermion/cli.py` |

### E05 · Anti-Slop Reporting & Custom Style Engine (`9/9` done)
*6 elite CTI archetypes, Fact-Ledger micro-slot generation for small/local LLMs, 5-tier Anti-Slop & ICD 203 linter, custom user report/template importer.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-026` | `done` | Phase 0 | `P0` | Empirical CTI Reporting Research (12 top publishers -> 6 canonical archetypes + 5-tier Anti-Slop taxonomy) | `docs/reporting` |
| `CF-027` | `done` | Phase 0 | `P0` | 6 Built-in Elite Report StyleProfiles (Executive, Campaign/Attribution, DFIR Walkthrough, Operational Advisory, Actor Profile, Malware Deep-Dive) | `src/kermion/reporting/profiles.py` |
| `CF-028` | `done` | Phase 0 | `P0` | 5-Tier Deterministic Anti-Slop & ICD 203 Linter (banlist, AI tells, likelihood+confidence collision, ungrounded IOCs/CVEs, generic mitigations, defang guard) | `src/kermion/reporting/linter.py` |
| `CF-029` | `done` | Phase 0 | `P0` | Zero-Slop FactSheet Compiler + Micro-Slot Report Generator (small-LLM safe + bounded repair loop + deterministic fallback) | `src/kermion/reporting/generator.py` |
| `CF-030` | `done` | Phase 0 | `P0` | Custom User Report Style & Template Importer (extract StyleProfile from user's own .md/.txt/.docx reports + house writing rules) | `src/kermion/reporting/style_extractor.py` |
| `CF-031` | `done` | v0.5 | `P2` | DOCX / PDF Export + Automated Takedown / Abuse Evidence Dossier (ICANN RDAP + ISO 28500 WARC) | `src/kermion/reporting/takedown.py` |
| `CF-032` | `done` | v0.5 | `P1` | Living Profiles + Semantic Case Diffing ('Git Diff for Intelligence') + Autonomous RFI Answering Engine | `src/kermion/reporting/rfi.py` |
| `CF-089` | `done` | v0.6 | `P1` | Living Actor Dossier Semantic Diffing ('Git Diff for Threat Actors': ASN/cert/TTP/sector deltas across snapshots with [F#] provenance) | `src/kermion/clusters.py` |
| `CF-091` | `done` | v0.7 | `P1` | Dual-Audience Synchronized Output (1-Page CISO Risk-Decision Brief + Technical SOC Brief) with Team House-Style Profile Extraction | `src/kermion/reporting/dual_brief.py` |

### E06 · Pluggable Analytical Frameworks & SATs (`7/7` done)
*Built-in Diamond Model, ATT&CK, ACH (+ Linchpin flip-test), Admiralty 6x6 (anti-circular), Kill Chain, Pyramid of Pain + Custom Org Framework loader.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-033` | `done` | Phase 0 | `P0` | Deterministic Admiralty 6x6 + Anti-Circular-Reporting Root-Origin Lineage + ICD 203 Abstention | `src/kermion/admiralty.py` |
| `CF-034` | `done` | Phase 0 | `P0` | Programmatic ACH Engine (Diagnosticity, ABSENT_I 'Dogs That Didn't Bark', Leave-One-Out Linchpin Flip-Test) | `src/kermion/ach.py` |
| `CF-035` | `done` | Phase 0 | `P0` | Pluggable Analytical Frameworks Registry (Diamond Model, ATT&CK, Kill Chain, Pyramid of Pain, ACH) + Custom Org Framework Loader | `src/kermion/frameworks.py` |
| `CF-036` | `done` | MVP v0.1 | `P1` | Non-destructive Canonical Alias Resolution (MITRE ATT&CK + Malpedia + MISP Galaxy preserving campaign procedure notes) | `src/kermion/aliases.py` |
| `CF-037` | `done` | v0.5 | `P2` | Extended SATs Suite: Key Assumptions Check (KAC), Red Hat (+ MITRE TIE), Premortem & I&W Matrices | `src/kermion/sats/` |
| `CF-087` | `done` | v0.6 | `P0` | Vendor-Grade UNC Intrusion-Set Cluster Lifecycle (create/score weighted Diamond overlap/audited merge & split/graduate UNC -> APT/FIN with anti-commodity-conflation guard) | `src/kermion/clusters.py` |
| `CF-088` | `done` | v0.6 | `P1` | Expanded Vendor-Babel Canonical Alias Graph (GTIG/Mandiant <-> Microsoft <-> CrowdStrike <-> Unit 42 <-> ESET <-> ATT&CK with procedure scope preservation) | `src/kermion/aliases.py` |

### E07 · Automated Investigation Playbooks (`3/4` done)
*Nuclei-style declarative automated playbooks uniting seeds, connectors/MCPs, Pivot Hygiene, frameworks & report generation.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-038` | `done` | Phase 0 | `P0` | Declarative Automated Investigation Playbook Engine + 3 starter playbooks (Phishing/Stealer, Incoming Report Triage, CVE SSVC Sieve) | `src/kermion/playbooks.py` |
| `CF-039` | `done` | MVP v0.1 | `P0` | Autonomous LLM Planner Mode inside Playbooks (dynamic branching, Devil's Advocate spawning, cost caps) | `src/kermion/llm_planner.py` |
| `CF-040` | `planned` | v0.5 | `P2` | Community Playbook Pack (ransomware-triage, iab-chatter-verify, stealer-log-itdr, vendor-breach-check) | `configs/playbooks/` |
| `CF-098` | `done` | v0.5.5 | `P0` | Evergreen Class-Level CTI Investigation Playbooks (8 classes: Infostealers, RAT/C2, AiTM Phishing, Edge-Appliance N-Day/APT, Ransomware/IAB, Supply-Chain/CI-CD, Cloud/SaaS Identity, Frontier AI Misuse) | `src/kermion/tradecraft.py` |

### E08 · Malware Triage, Cybercrime, VTI & Org Digital Twin (`8/11` done)
*Sandbox/MACO configs, Telegram/Discord exfil pivot, Fake CVE PoC scanner, ransomware.live/IAB/stealer logs, Org EASM & supply-chain correlation.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-041` | `done` | Phase 0 | `P0` | Offline Quarantined Text/Config Ingestor (defanged IOCs, SHA256, CVE, ATT&CK, Telegram Bots, Discord Webhooks, Crypto) | `src/kermion/connectors/local_ingest.py` |
| `CF-042` | `done` | MVP v0.1 | `P1` | Apache-2.0 Safe PDF & Web Article Ingestion (pypdfium2 + pdfplumber + trafilatura>=1.8.0) | `src/kermion/connectors/doc_ingest.py` |
| `CF-043` | `done` | MVP v0.1 | `P1` | Fake CVE PoC Malware Scanner for GitHub (protects analysts/red-teamers from trojanized PoCs) | `src/kermion/vti/poc_vetter.py` |
| `CF-044` | `done` | MVP v0.1 | `P1` | Org Context Profile / Digital Twin (ASNs, domains, CPE/SBOM, vendors, PIRs) for 'Does This Affect US?' scoring | `src/kermion/org_context.py` |
| `CF-045` | `planned` | v0.5 | `P1` | Sandbox & Malware Config Bridge (CAPEv2, ANY.RUN, Triage, MACO, PDB/.NET TypeLib/Go BuildID/LNK metadata) | `src/kermion/malware/` |
| `CF-046` | `done` | v0.5 | `P2` | Cybercrime Modules: ransomware.live + IAB Triage + Infostealer Session-Cookie ITDR + Multilingual Slang Decoder | `src/kermion/cybercrime/` |
| `CF-047` | `idea` | v1.0 | `P2` | Agentic RE Bridge (FLARE capa + FLOSS + GhidraMCP automated config decryption) | `src/kermion/malware/re_bridge.py` |
| `CF-048` | `idea` | v1.0 | `P3` | Patch-Diff N-Day Analyzer + Crypto Ransom Wallet Clustering (BTC/ETH/TRON) + Fake Mobile App Monitor | `src/kermion/advanced/` |
| `CF-097` | `done` | v0.5 | `P0` | 6 Canonical Auto-Detecting Security Telemetry Adapters (Sysmon/EVTX/OCSF, Zeek/Suricata EVE, CloudTrail/Entra ID, CCCS MACO + CAPE/Triage Malware Configs, RFC 5322 .eml Phishing, STIX/MISP) | `src/kermion/telemetry/universal_ingest.py` |
| `CF-099` | `done` | v0.5 | `P0` | Living Malware Family & MACO Config Registry (LummaC2, Vidar 2.0, Stealc, Rhadamanthys, ACR/Amatera EtherHiding, RedLine, AsyncRAT, Remcos, Cobalt Strike, Sliver, Havoc, Evilginx3, Tycoon2FA) with 180-day freshness guard | `src/kermion/tradecraft_data/malware_registry.json` |
| `CF-090` | `done` | v0.7 | `P0` | Sidecar RFI Intake & Org Digital Twin Exposure Engine (triage_rfi_against_org mapping CVEs/TTPs to CPE/SBOM/ASNs/DeTT&CT coverage + SSVC urgency) | `src/kermion/org_context.py + src/kermion/mcp_server.py` |

### E09 · Detection Engineering, Hunting & Purple Team (`6/6` done)
*Validated Sigma v2 (pySigma), YARA-X (+ Goodware FP check), Suricata/Zeek/VQL, 3D Coverage Gap Mapping (DeTT&CT + STP), Atomic Red Team / Caldera.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-049` | `done` | Phase 0 | `P0` | OASIS STIX 2.1 Bundle + ATT&CK Navigator v4.5 + Provenance-Linked Sigma/YARA-X Scaffolds | `src/kermion/exporters.py` |
| `CF-050` | `done` | MVP v0.1 | `P1` | Real Compiler Validation Loop: YARA-X 1.x compile/lint + optional [sigma] pySigma (SPL, KQL, ES|QL, YARA-L) | `src/kermion/detections/validator.py` |
| `CF-051` | `done` | v0.5 | `P1` | Benign Goodware Corpus FP Gate for YARA-X + Synthetic Positive/Negative Unit Test Manifests for Sigma | `src/kermion/detections/fp_gate.py` |
| `CF-052` | `done` | v0.5 | `P1` | 3D Coverage Gap Mapping (DeTT&CT + ATT&CK v18 Detection Strategies + Summiting the Pyramid STP 1-5 + D3FEND) | `src/kermion/detections/coverage_gap.py` |
| `CF-053` | `done` | v0.5 | `P2` | Purple Team Emulation Compiler (Attack Flow -> Atomic Red Team YAML / Stratus / Caldera) + PEAK/TaHiTI Hunt Cards | `src/kermion/purple/` |
| `CF-086` | `done` | v0.5.5 | `P1` | 1-Call Detection-as-Code & Hunting PR Packager in Sidecar MCP (validated Sigma v2 + YARA-X goodware FP gate + KQL/SPL + PEAK Hunt Cards) | `src/kermion/detections/pr_packager.py + src/kermion/mcp_server.py` |

### E10 · Web Console UX, Watchtower IOFA & Ecosystem Sync (`9/9` done)
*Next.js Dual-Graph UI (@xyflow/react + graphology/sigma.js), Temporal Graph Replay, Watchtower IOFA, Built-in MCP Server, OpenCTI/MISP/DFIR-IRIS sync.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-054` | `done` | MVP v0.1 | `P0` | Local Control Plane API (Flask 127.0.0.1 bind + One-Time Setup Token; async FastAPI/SSE upgrade in CF-076) | `src/kermion/web/app.py` |
| `CF-055` | `done` | MVP v0.1 | `P0` | Self-Contained Air-Gapped Dual-Graph Web Console (SVG Entity/Exploration Canvas + Clickable SHA-256 Receipts + Report Studio) | `src/kermion/web/templates/console.html` |
| `CF-056` | `done` | MVP v0.1 | `P1` | Built-in Kermion MCP Server (let Claude Desktop / Cursor / SOC agents query verified Dual-Graph under TLP) | `src/kermion/mcp_server.py` |
| `CF-057` | `done` | v0.5 | `P1` | Continuous Watchtower Mode (IOFA pre-attack staging monitor on CT logs, pDNS, urlscan, ransomware.live) | `src/kermion/watchtower.py` |
| `CF-058` | `done` | v0.5 | `P2` | Temporal Graph Replay (bi-temporal time-slider cinema of adversary infra spin-up & rotation inside air-gapped HTML dossier) | `src/kermion/reporting/html_report.py` |
| `CF-059` | `done` | v0.5 | `P2` | Bidirectional Ecosystem Sync (OpenCTI CE, MISP w/ Warninglist safety, DFIR-IRIS/TheHive, Detection-as-Code GitHub PRs) | `src/kermion/integrations/` |
| `CF-085` | `done` | v0.5.5 | `P1` | Bidirectional OpenCTI (STIX 2.1 / GraphQL) & MISP (Event/Attribute + Warninglist) Bridge with decay scores and SHA-256 receipts | `src/kermion/integrations/opencti_misp.py` |
| `CF-093` | `done` | v0.8 | `P1` | Multi-Analyst PostgreSQL 16 Live Team Mode & Interactive Case Cockpit UI (1-click Retract, Approve Dreamer, ACH Flip-Test & Live Graph) | `src/kermion/web/ + src/kermion/storage_pg.py` |
| `CF-095` | `done` | v1.0 | `P1` | Public v1.0.0 Practitioner Release (End-to-End Enterprise Claude Code + Proxy Demo, Signed Releases & Peer-Reviewed Benchmark Suite) | `docs/ + examples/` |

### E11 · Full Blue Team Expansion (All Defensive Security Disciplines — 2027+ Vision) (`3/9` done)
*Evolve Kermion from CTI-first into a modular Defensive Security OS countering machine-speed AI attacks (ARTEX, etc.) across DFIR/IR, SOC, Cloud/Identity, VM/AppSec, Purple Team & GRC via community-validated Domain Packs.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-060` | `done` | v1.0 | `P1` | Modular Defensive Domain Pack SDK (plugin contract for non-CTI Blue Team packs: connectors, hygiene, frameworks, playbooks, report profiles) | `src/kermion/packs/` |
| `CF-061` | `idea` | v1.0 | `P1` | [Research + Pack] DFIR & Incident Response Pack (Host/Identity/Network blast-radius graph, EVTX/Hayabusa/Plaso/Velociraptor/OpenRelik timeline, PICERL & NIST 800-61r3 playbooks, breach notification briefs) | `packs/dfir_ir/` |
| `CF-062` | `idea` | v1.0 | `P1` | [Research + Pack] SOC Alert Triage & Machine-Speed Investigation Pack (autonomous Tier-1/2 enrichment, FP suppression w/ SHA-256 receipts, HITL escalation & containment approval gates) | `packs/soc_triage/` |
| `CF-063` | `done` | v0.5 | `P1` | [Research + Pack] Dedicated Counter-AI / Counter-ARTEX Defense Pack (detecting 2-25s AI attack bursts, 1500 cmds/hr anomalies, Go proxy TLS mismatches, cloud honey-tokens & defensive deception) | `packs/counter_ai/` |
| `CF-064` | `idea` | v1.0 | `P1` | [Research + Pack] Cloud & Identity CDR/ITDR Pack (AWS CloudTrail / Entra ID / GCP / K8s attack-path & privilege-escalation triage, session-cookie hijack correlation, decoy IAM credentials) | `packs/cloud_itdr/` |
| `CF-065` | `idea` | v1.0 | `P2` | [Research + Pack] Vulnerability Management, CTEM & AppSec Pack (reachability + KEV/EPSS/SSVC prioritization, PR/SBOM supply-chain triage, developer-ready remediation tickets against AI pentesters) | `packs/vm_appsec/` |
| `CF-066` | `idea` | v1.0 | `P2` | [Research + Pack] Purple Team & Continuous Control Validation Pack (auto-convert advisories & incidents into Atomic Red Team / Stratus / Caldera / OpenAEV validation campaigns) | `packs/purple_team/` |
| `CF-067` | `idea` | v1.0 | `P2` | [Research + Pack] GRC, TPRM & Regulatory Evidence Pack (NIS2 24h/72h, GDPR 72h, DORA, SOC2 defensible incident dossiers compiled from hash-chained audit ledger + vendor breach tracking) | `packs/grc_compliance/` |
| `CF-068` | `done` | v1.0 | `P2` | Open-Source Community Domain-Expert Contribution & Validation Guide (RFCs, sample datasets & eval suites so DFIR/SOC/Cloud practitioners co-author and validate packs) | `docs/CONTRIBUTING_PACKS.md` |

### E12 · Frontier AI Threat Intel, Applied ML, Evals & Large-Scale Telemetry (`12/12` done)
*Upgrade from deterministic heuristics to quantitative evaluation harnesses, cascaded ML misuse/injection classifiers, embedding campaign clustering, DuckDB/BigQuery multi-million-row SQL hunting, Frontier AI Threats (MITRE ATLAS / FSF), closed-loop AI mitigations, and async + Go production runtime.*

| ID | Status | Phase | Prio | Feature | Module |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `CF-069` | `done` | v0.5 | `P0` | Native Google Gemini Provider + Latency Tracking + Bounded Retry & Structured JSON Validation in LLMRouter | `src/kermion/llm.py` |
| `CF-070` | `done` | v0.5 | `P0` | Quantitative Evaluation Harness v1 (Precision/Recall/F1/PR-AUC/FPR@95%TPR/Hallucination/Abstention across 76 adversarial & realistic cases + CLI eval + GitHub CI) | `src/kermion/evals/` |
| `CF-071` | `done` | v0.5 | `P0` | Cascaded ML Prompt-Injection & AI-Misuse Classifier (Stage-1 TF-IDF/Structural Logistic Regression + Gray-Zone Stage-2 LLM Verifier + Context-Aware IOC Extractor) | `src/kermion/ml/classifier.py` |
| `CF-072` | `done` | v0.5 | `P0` | Large-Scale Telemetry SQL Hunting Engine (DuckDB + Parquet + BigQuery ANSI SQL for multi-million-row AI/LLM abuse hunting via window functions & recursive CTEs) | `src/kermion/telemetry/` |
| `CF-073` | `done` | v0.5 | `P0` | Frontier AI Threat Intelligence Pack (MITRE ATLAS + DeepMind FSF Cyber/Autonomy: Adversarial Agent & MCP Trace Analyzer, Confused-Deputy Exfil & Sandbox Escape Forensics + Sigma Rules) | `src/kermion/packs/ai_threat_intel.py` |
| `CF-074` | `done` | v0.5 | `P1` | Semantic Campaign & Threat Actor Clustering (Cohesion-Gated Hybrid Multi-View TF-IDF + Pluggable Dense Embeddings + Exact ARI/NMI/FMR Benchmark) | `src/kermion/ml/clustering.py` |
| `CF-075` | `done` | v0.5 | `P1` | Closed-Loop AI Mitigation Exporter (auto-compile confirmed threats into classifier hard-negative/positive training sets, guardrail policies & before/after eval regression diffs) | `src/kermion/ml/mitigation_compiler.py` |
| `CF-076` | `done` | v1.0 | `P1` | Async Concurrent OSINT Dispatcher + SQLite Disk TTL Cache + Noise-Governor Profiles + Go Egress & Recording Proxy Sidecar (CF-021) | `src/kermion/egress.py + go/egress-proxy/` |
| `CF-078` | `done` | v0.3 | `P0` | Track E Controlled Sidecar Ablation Benchmark (8-scenario Bare LLM vs Kermion Sidecar harness across offline CI & live Gemini Lite/Flash/Pro tiers) | `src/kermion/evals/sidecar_ablation.py + evals/sidecar_ablation_scorecard.md` |
| `CF-079` | `done` | v0.3 | `P0` | Frontier AI Multi-Turn Kill-Chain Escalation, Cross-Account Sybil Task Sharding & Track F Adversarial Evasion Robustness Stress-Test | `src/kermion/packs/misuse_trajectory.py + src/kermion/evals/misuse_evasion_benchmark.py` |
| `CF-096` | `done` | v0.5 | `P0` | Out-of-Core DuckDB Universal Telemetry Dump Inspector & Read-Only SQL Triage (JSONL/CSV/TSV/Parquet/SQLite/.gz -> schema inspection, safe read-only SQL & SHA-256 Dual-Graph ingestion) | `src/kermion/telemetry/universal_ingest.py` |
| `CF-094` | `done` | v0.9 | `P1` | Streaming Windowed Frontier AI Misuse Detector & Enterprise AI Gateway Guardrail Policy Compiler | `src/kermion/packs/misuse_trajectory.py + src/kermion/ml/mitigation_compiler.py` |
