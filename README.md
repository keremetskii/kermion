# Kermion

**Order out of Chaos — An open-source, purely defensive research assistant for Cyber Threat Intelligence analysts and AI security teams.**

[![CI — Tests & Quantitative Evals](https://github.com/keremetskii/kermion/actions/workflows/ci.yml/badge.svg)](https://github.com/keremetskii/kermion/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

> *Why the name?* **Kermion** blends *Kerem* with *Fermion* — the particles in physics that obey the exclusion principle and stop matter from collapsing into chaos, giving structure to everything in the universe. Threat intelligence is the same job: turning messy logs, domains, and infrastructure into clear, verified structure.

---

## Why Use Kermion?

If you work in Threat Intelligence, Incident Response, or SOC engineering, you probably know this routine:

1. You get a single suspicious domain, IP, hash, or raw threat report.
2. You open 15 browser tabs (DNS, WHOIS, VirusTotal, urlscan, crt.sh, ThreatFox, Shodan...) and copy-paste into spreadsheets.
3. Halfway through, you pivot on a Cloudflare proxy IP or a default server icon and accidentally drag thousands of unrelated websites into your investigation.
4. When you try to speed up reporting with an LLM, it writes generic buzzwords, invents CVEs, forgets where a fact came from, or risks leaking sensitive internal data to a cloud API.

**Kermion automates the tedious parts of that workflow while keeping your analysis honest, passive, and verifiable:**

```mermaid
flowchart LR
    A["1. Single Lead<br/>Domain, IP, CVE,<br/>Report, or AI Logs"] --> B["2. Passive Enrichment<br/>17+ OSINT &amp; Threat Feeds<br/>(Zero Active Scanning)"]
    B --> C["3. Noise &amp; Safety Filters<br/>Blocks Cloudflare Traps,<br/>Generic Favicons &amp; Injections"]
    C --> D["4. Evidence Graph &amp; ACH<br/>Timestamped Receipts +<br/>Competing Hypotheses"]
    D --> E["5. Ready Deliverables<br/>Verified Report (0 Slop) +<br/>STIX 2.1, Sigma &amp; YARA"]
```

* **Start from one clue, get the full picture:** Give Kermion a domain, IP, ASN, hash, CVE, or raw report. It queries up to 17+ threat intel and infrastructure sources automatically — **strictly passively by default**, so attackers never see you looking.
* **Stay out of dead ends:** Automatically recognizes Cloudflare/CDN proxies, shared hosting, sinkholes, parked domains, and overly generic favicons (for example, blocking a default favicon shared by 16,000+ unrelated servers) so your graph and firewall blocklists stay clean.
* **Show your receipts:** Every single fact is linked back to its original raw source with a cryptographic checksum and timestamp. Instead of confirming your first hunch, Kermion tests competing explanations side by side.
* **Reports you can actually send:** Every sentence in a generated report must cite a verified fact, safely defang indicators (`evil[.]example`), and pass an automated anti-fluff quality check — no invented hashes, no *"ever-evolving threat landscape"* filler. You also get ready-to-use **STIX 2.1**, **Sigma**, **YARA**, and **ATT&CK Navigator** files.
* **Privacy & sensitivity enforced by code:** Mark a case as confidential (`TLP:RED` or `TLP:AMBER+STRICT`), and Kermion refuses to send a single byte to external APIs or cloud LLMs — automatically switching to local models (Ollama / vLLM).
* **Hunt AI & agent abuse at scale:** Scan **1,000,000+ rows of LLM API logs in under a second** (DuckDB + Parquet, with BigQuery SQL export) to spot model scraping/distillation, jailbreak fuzzers, and hijacked keys — and audit AI agent/MCP execution traces for prompt-injection tool hijacks and secret exfiltration.

---

## What a Real Run Looks Like

Starting from a single Vidar infostealer subdomain (`lc[.]bonus202[.]org`), Kermion ran passively end-to-end and produced:

| Step | What Kermion Did Automatically |
| :--- | :--- |
| **Infrastructure Mapping** | Found the parent domain (`bonus202[.]org`), sibling subdomain (`oyp[.]bonus202[.]org`), RDAP registration date, 7 passive DNS records, and 4 ThreatFox Vidar hits. |
| **Trap Filtering** | Caught **5 Cloudflare proxy IPs** (`104.21.x.x`, `172.67.x.x`, `188.114.x.x`) and kept them **out** of the firewall IOC blocklist — leaving only the 3 real malicious domains. |
| **Competing Hypotheses** | Ranked 3 explanations (dedicated Vidar C2 vs. shared traffic system vs. benign parked domain) with explicit Devil's Advocate scoring. |
| **Report & Detections** | Generated a citation-backed intelligence brief (`100/100` lint score, zero fallbacks, `$0.002` in Gemini API cost) plus STIX 2.1 and Sigma DNS detection rules. |

**Blind GTIG Rediscovery Benchmark (`ARMORY CASTLE` vSphere campaign):** Given **only 2 seed IPs and 1 SHA-256 hash** (with 9/11 published IPs and 4/4 CVEs held out blind), Kermion autonomously rediscovered **`4/4` hidden CVEs** (`CVE-2025-22457`, `CVE-2026-102764`, `CVE-2026-123890`, `CVE-2026-59309`), **`2/9` hidden Thai ISP `/24` relay IPs** (segregated cleanly as Unverified Hunting Leads while skipping commercial VPS `/24` expansion on Hetzner `AS24940`), the campaign name **`ARMORY CASTLE`**, malware **`BONESAW` / `SAWSNAKE`**, and **2 hidden SHA-256 hashes** — while Frontier Pro ACH independently flagged multi-tenant ORB conflation (`H2`) and the ICD 203 confidence cap prevented overclaiming `High Confidence` on an unresolved tie.

---

## Quick Start (3 Minutes)

Kermion works **out of the box with 10 free, keyless OSINT sources** — no credit card or paid keys required to try it.

```bash
# 1. Clone and install (includes DuckDB analytics + test suite)
git clone https://github.com/keremetskii/kermion.git
cd kermion
pip install -e ".[dev]"

# 2. See which free & optional sources are active
cp .env.example .env   # optional: add GEMINI_API_KEY, ABUSECH_AUTH_KEY, VT_API_KEY, SHODAN_API_KEY...
kermion env-check

# 3. Run a passive investigation from one indicator or a raw threat report
kermion investigate example.com --max-hops 1
kermion investigate example.com --report-file advisory.txt --llm gemini/gemini-flash-latest --max-hops 2

# 4. Launch the local interactive Web Console (visual graph + report studio + receipt inspector)
kermion serve --live-connectors --llm gemini/gemini-flash-latest

# 5. Try the 1-million-row AI misuse SQL hunt (DuckDB + Parquet + BigQuery SQL export)
kermion hunt-ai --rows 1000000 --export-bigquery sql/bigquery_ai_hunts

# 6. Audit an AI Agent / MCP tool trace for prompt-injection hijacks & secret exfiltration
kermion trace-scan configs/sample_agent_trace.json

# 7. Export a standalone air-gapped interactive HTML dossier (double-click in any browser!)
kermion report <investigation_id> --format html --out dossier.html
```

---

## Use Without Any LLM API Key (Claude Code Enterprise · Gemini CLI · Cursor)

Already have **Claude Code Enterprise (Opus/Sonnet)**, **Google Gemini CLI (Gemini Pro / Neon)**, or **Cursor** at work, where personal LLM API keys are not allowed?

Kermion ships **ready to plug in as a Zero-LLM-Key MCP Server (`15` tools + `4` built-in slash workflows)**: your host frontier model acts as the analytical strategist, while Kermion handles passive OSINT, Pivot Hygiene, ML prompt-injection quarantine, Dual-Graph receipts, ACH math, DuckDB SQL hunting, and 5-tier Anti-Slop linting.

```mermaid
flowchart LR
    Host["Your Existing Agent<br/>Claude Code Enterprise (Opus)<br/>or Google Gemini CLI (Pro/Neon)"] <-->|"MCP (stdio · TLP-Gated)<br/>$0 Extra LLM Key"| MCP["Kermion MCP Server v2<br/>15 Deterministic Tools + 4 Workflows"]
    MCP --> Eng["17+ Passive OSINT · Pivot Hygiene<br/>ML Quarantine · Dual-Graph · ACH Math<br/>1M-Row DuckDB SQL · Anti-Slop Linter"]
```

* **Claude Code Enterprise / Project Auto-Discovery:** Just clone this repo and open it in Claude Code — [`.mcp.json`](.mcp.json), [`.claude-plugin/plugin.json`](.claude-plugin/plugin.json), [`CLAUDE.md`](CLAUDE.md), and [`skills/kermion-cti-analyst/SKILL.md`](skills/kermion-cti-analyst/SKILL.md) wire everything automatically.
* **Google Gemini CLI Extension:** Manifest [`gemini-extension.json`](gemini-extension.json) + [`GEMINI.md`](GEMINI.md) are included at repo root (`gemini extensions install https://github.com/keremetskii/kermion`).
* **Standalone / Air-Gapped (`TLP:RED`):** Run `kermion mcp-serve --tlp-max RED --offline` to enforce strict zero-egress operation.

### Everyday Analyst Commands

| What you want to do | Command |
| :--- | :--- |
| Check if an IP/domain is a CDN or sinkhole trap | `kermion hygiene 104.21.45.12` |
| Resolve threat actor aliases across vendors | `kermion alias "Midnight Blizzard"` |
| Prioritize a vulnerability (CISA SSVC) | `kermion ssvc CVE-2024-21887 --kev --impact total --mission essential` |
| Scan a downloaded GitHub PoC for hidden malware (Python AST + binary headers) | `kermion poc-scan ./suspicious-poc` |
| Pin external/internal MCP server tool manifests (SHA-256 TOFU) | `kermion mcp-pin configs/mcp_servers.example.json` |
| Audit an AI Agent / MCP execution trace | `kermion trace-scan configs/sample_agent_trace.json` |
| Compile closed-loop ML/Sigma/MCP mitigations w/ regression diff | `kermion compile-mitigations --incident my_case --attack-file attacks.txt` |
| Learn your team's report template from `.md`/`.docx` reports | `kermion extract-style sample.docx --profile-id my_team --name "My Team" --out style.json` |
| Run curated 76-case evals or 120-case external noisy ML benchmark | `kermion eval --profile compare` / `kermion eval --track external_noisy --profile compare` |

---

## Data Sources & Models

You control exactly what Kermion connects to:

* **Free & Keyless (active immediately):** DNS-over-HTTPS, ICANN RDAP, RIPEstat BGP/ASN, Shodan InternetDB, crt.sh Certificate Transparency, urlscan.io public search, FIRST EPSS, CISA KEV, NVD 2.0, ransomware.live.
* **Optional Free / Paid API Keys (auto-enabled via `.env`):** Abuse.ch (`ThreatFox`, `MalwareBazaar`, `URLhaus`), VirusTotal, AlienVault OTX, Validin Passive DNS, Shodan API (favicon/SSL hunting with automatic global cardinality gate), Censys.
* **LLMs (bring your own or stay 100% local):** Local **Ollama / vLLM / llama.cpp** (mandatory for `TLP:RED`), **Google Gemini**, **Anthropic Claude**, **OpenAI**, **DeepSeek**, and **OpenRouter** — all governed by token & USD spending limits.

---

## Under the Hood (How It's Built)

If you are an engineer, researcher, or technical reviewer, expand the sections below for visual architecture diagrams, security invariants, and measured benchmarks.

<details open>
<summary><strong>1. Core Architecture &amp; Tradecraft Internals</strong></summary>

```mermaid
flowchart TD
    subgraph Inputs["Inputs &amp; Passive Collection"]
        Seed["Seed IOC / Raw Report / Agent Trace"]
        OSINT["17+ Passive Connectors<br/>(Keyless + BYOK + MCP Servers)"]
    end

    subgraph Guardrails["Hard Policy &amp; Safety Kernel"]
        TLP["TLP 2.0 &amp; PAP Policy Gate<br/>(TLP:RED forces Air-Gapped Local)"]
        Hygiene["Pivot Hygiene Kernel<br/>(CDN, Sinkhole, Parking, Cardinality &gt;250)"]
        ML["Cascaded ML Injection Guard<br/>(Quarantines Untrusted OSINT &amp; MCP)"]
    end

    subgraph DualGraph["Dual-Graph Persistence (SQLite / PostgreSQL 16)"]
        Reality["Threat Reality Graph<br/>(Deduplicated Entities &amp; Bi-Temporal Edges)"]
        Explore["Investigation Exploration Graph<br/>(Goals, Intents, Hints, Hypotheses)"]
        Ledger["Immutable SHA-256 Receipts &amp;<br/>Hash-Chained Audit Ledger"]
    end

    subgraph Reasoning["Analytical Rigor &amp; Reporting"]
        Router["Model-Agnostic LLM Router<br/>(FinOps Budgets + Prompt Cache)"]
        LocalLLM["Local Ollama / vLLM<br/>(TLP:RED / AMBER+STRICT)"]
        CloudLLM["Gemini / Claude / OpenAI<br/>(TLP:CLEAR / GREEN)"]
        ACH["Admiralty 6x6 + Heuer ACH<br/>(Devil's Advocate &amp; Linchpin Flip)"]
        Linter["5-Tier Anti-Slop &amp; ICD 203 Linter<br/>(Auto-Repair Loop + Zero-Slop Fallback)"]
    end

    Seed --> TLP
    TLP --> OSINT --> ML --> Hygiene
    Hygiene --> Reality
    Hygiene --> Explore
    OSINT --> Ledger
    Reality --> ACH --> Linter
    Explore --> Router
    Router -->|"Sensitive TLP"| LocalLLM
    Router -->|"Permitted TLP"| CloudLLM
    LocalLLM --> Linter
    CloudLLM --> Linter
    Linter --> Out["Web Console · Markdown Briefs · STIX 2.1 · Sigma · YARA"]
```

* **Dual-Graph Storage (`storage.py`, `sql/schema_postgres.sql`, partial `storage_pg.py`):** Separates the *Threat Reality Graph* (deduplicated bi-temporal entities & relationships) from the *Investigation Exploration Graph* (goals, intents, hypotheses, hints, and hygiene blocks) with full engine parity in SQLite (`storage.py`) and a PostgreSQL 16 schema + partial adapter (`storage_pg.py`, full parity in progress), backed by a SHA-256 hash-chained audit ledger.
* **Pivot Hygiene, Hunting Leads & Origin Unwrap (`hygiene.py`, `origin_unwrap.py`):** Blocks or reroutes CDN/cloud edges, RFC1918/metadata SSRF (`169.254.169.254`), sinkholes, domain parking, auto-generated ISP/VPS reverse-DNS PTRs, commercial multi-tenant VPS `/24` expansion traps (Hetzner, AWS, GCP, Azure, OVH, DigitalOcean), shared hosting density traps, bulk CAs, `misp-warninglists`, and high-cardinality Shodan artifacts (`>250` global hosts). Speculative `/24` / pulse co-occurrence discoveries are strictly segregated as **Unverified Hunting Leads** until corroborated. Includes 5-signal Origin IP Unwrap behind CDNs and pure-Python `mmh3` favicon hashing.
* **Analytical Rigor (`admiralty.py`, `ach.py`, `sats.py`, `frameworks/`):** Deterministic NATO 6×6 Admiralty grading with anti-circular-reporting (`root_origin_id` deduplication), Heuer's Analysis of Competing Hypotheses (ACH) with automated Linchpin flip-testing and **ICD 203 ACH Tie-Breaker Confidence Caps** (forbids `High Confidence` / exclusive attribution when a Devil's Advocate hypothesis is not falsified), Extended SATs, Diamond Model, MITRE ATT&CK, and custom org framework import.
* **Zero-Slop Micro-Slot Reporting & AppSec Hardening (`reporting/`, `web/`):** 6 built-in CTI report archetypes + custom style extractor + self-contained air-gapped HTML dossiers (strict CSP, pure DOM rendering with zero `innerHTML` XSS sinks). Tables, Confirmed IOCs vs. Hunting Leads, timelines, and Sigma/YARA rules are rendered deterministically with real per-entity `[F#]` lineage; prose slots pass through a 5-tier anti-slop & ICD 203 linter. `TLP:RED` / `TLP:AMBER+STRICT` enforce strict loopback validation (`127.0.0.1` / `localhost` / `::1`) on local LLM endpoints.
* **MCP Governance (`mcp_registry.py`, `mcp_transport.py`, `mcp_server.py`):** Live `stdio` (non-blocking timeout queue) and Streamable HTTP MCP with SHA-256 manifest pinning (`kermion mcp-pin`, `.kermion/mcp.lock.json`), Bell–LaPadula cross-server exfiltration blocking, declarative `arg_template` rendering, and JSONPath-to-Dual-Graph typed relationship extractors (`--mcp-config`).
* **Daily Analyst Ergonomics (`cli.py`, `doc_ingest.py`, `exporters.py`, `poc_vetter.py`):** Native ingestion of PDF, DOCX, HTML (with ClickFix & HTML Smuggling detection), CAPEv2/Triage sandbox JSON, multi-seed batch lists (`--seeds-file`), STIX 2.1 round-trip import/export (`--stix-file`), corporate `INTERNAL_ASSET` RFC1918 graph mode (internal MCP only; strictly blocked from external OSINT), and real Python **AST static analysis** in `kermion poc-scan`.

</details>

<details>
<summary><strong>2. Large-Scale SQL Threat Hunting for AI Abuse (DuckDB + Parquet + BigQuery)</strong></summary>

```mermaid
flowchart LR
    PQ["1,000,000+ AI API Log Rows<br/>(ZSTD Parquet · 18.5 MB)"] --> Duck["DuckDB Columnar Engine<br/>(328 ms · 12.1M rows/sec)"]
    Duck --> H1["HUNT-AI-001<br/>Model Distillation Sybils<br/>(AML.T0024)"]
    Duck --> H2["HUNT-AI-002<br/>Adaptive Jailbreak Fuzzer<br/>(LAG Window · AML.T0054)"]
    Duck --> H3["HUNT-AI-003<br/>Agentic Cyber-Ops Abuse<br/>(AML.T0048)"]
    Duck --> H4["HUNT-AI-004<br/>Hijacked Key Quota Drain<br/>(FIRST_VALUE · AML.T0040)"]
    H1 --> Rec["HUNT-AI-005<br/>WITH RECURSIVE 2-Hop Pivot<br/>(Finds Sleeper Accounts)"]
    H3 --> Rec
    Rec --> DG["Dual-Graph Ingestion (Admiralty A2)<br/>+ Exported BigQuery .sql Playbooks"]
```

Measured benchmark on **1,000,000 API log rows** (`18.5 MB` ZSTD Parquet, `1,842` accounts, including realistic hard negatives — Enterprise CI/CD review bots, authorized internal safety eval teams, and heavy legitimate SaaS backends — see [evals/ai_hunting_1m_scorecard.md](evals/ai_hunting_1m_scorecard.md) and exported BigQuery SQL in [sql/bigquery_ai_hunts/](sql/bigquery_ai_hunts/)):

| Hunt ID | AI Threat Scenario | MITRE ATLAS | Flagged Accts | Latency | Precision | Recall | Hard-Neg FPs |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `HUNT-AI-001` | Distributed Model Extraction / Distillation | `AML.T0024 / AML.T0044` | `15` | `55.7 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-002` | Adaptive Safety-Filter Fuzzing & Bypass | `AML.T0054` | `6` | `92.0 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-003` | Coordinated Agentic Cyber-Ops Abuse | `AML.T0048` | `5` | `33.6 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-004` | Compromised API Key Hijack / Quota Drain | `AML.T0040 / T1078` | `5` | `147.0 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-005` | Recursive 2-Hop Sleeper Account Discovery | `WITH RECURSIVE` | `3` (Hop 1 &amp; 2) | — | — | — | `0` |

</details>

<details>
<summary><strong>3. Frontier AI Agent &amp; MCP Trace Forensics (MITRE ATLAS + DeepMind FSF)</strong></summary>

```mermaid
flowchart LR
    Trace["AI Agent / MCP Execution Trace<br/>(JSON / JSONL Tool Calls)"] --> A1["AGENT-001<br/>ML Prompt-Injection -&gt;<br/>Sensitive Tool Hijack"]
    Trace --> A2["AGENT-002<br/>Confused-Deputy Secret Read<br/>-&gt; External Exfiltration"]
    Trace --> A3["AGENT-003 / 004<br/>Autonomous Exploit Chain &amp;<br/>Sandbox Escape (FSF)"]
    Trace --> A4["AGENT-005 / 006<br/>MCP Rug-Pull Schema Hash<br/>&amp; System-Prompt Extraction"]
    A1 --> Risk["DeepMind FSF Risk Tier +<br/>MITRE ATLAS Mapping"]
    A2 --> Risk
    A3 --> Risk
    A4 --> Risk
    Risk --> Fix["Closed-Loop Mitigations<br/>(MCP Pin, Egress Block, Sigma, Dual-Graph)"]
```

Built in `src/kermion/packs/ai_threat_intel.py` (`kermion trace-scan configs/sample_agent_trace.json`) alongside the Counter-AI / Counter-ARTEX Defense Pack (`src/kermion/packs/counter_ai.py`) with 6 ready-to-transpile Sigma detection rules.

</details>

<details>
<summary><strong>4. Cascaded ML Prompt-Injection Defense &amp; Quantitative Evals</strong></summary>

```mermaid
flowchart LR
    Raw["Untrusted OSINT / Web /<br/>MCP Tool Description"] --> Deob["Deobfuscator<br/>(Base64, Split-Chars, Bidi)"]
    Deob --> S1["Stage 1: Offline ML Classifier<br/>(TF-IDF + Structural LogReg · &lt;2ms)"]
    S1 -->|"Score &lt; 0.30 (Clean)"| Pass["Allow into Pipeline"]
    S1 -->|"0.30 &lt;= Score &lt; 0.72 (Gray Zone)"| S2["Stage 2: TLP-Gated LLM Verifier<br/>(Local Ollama or Cloud Gemini)"]
    S1 -->|"Score &gt;= 0.72 (High Risk)"| Quar["Instant Quarantine +<br/>SHA-256 Receipt Flag"]
    S2 -->|"Benign"| Pass
    S2 -->|"Attack"| Quar
```

Every commit is verified in GitHub Actions against `61` automated tests (including XSS/CSP, loopback TLP:RED, non-blocking MCP timeout, ACH tie-breaker, Python 3.11 AST syntax, Python AST PoC vetting, `INTERNAL_ASSET` egress firewall, and zero-feature-leakage regression gates) and two quantitative evaluation suites:

1. **Curated 76-case Offline Regression Suite** ([evals/v1_ml_cascade_comparison.md](evals/v1_ml_cascade_comparison.md)):
   * Track A (32 cases): Baseline Regex `F1=0.533` (`Bypass=0.600`) → Zero-Leakage Offline Stage-1 ML `F1=0.889` (`P=1.000`, `R=0.800`, `FPR=0.000`, `PR-AUC=1.000`; 4 subtle cases escalate to Stage-2 LLM → `F1=1.000`).
   * Track B (20 cases): Hallucination `0.229 → 0.000`, Abstention `0.667 → 1.000`.
   * Track C (24 cases): Pivot Hygiene Exact Accuracy `1.000`, False-Block Rate `0.000`.

2. **Independent 120-Case External Noisy Benchmark** (PINT / AgentDojo / InjecAgent / OOD 5-language / bureaucratic social engineering + 60 nasty benign hard negatives including blogs quoting jailbreaks, Sysmon logs, MCP schemas, and YARA rules — full threshold sweep & error analysis in [evals/external_noisy_ml_scorecard.md](evals/external_noisy_ml_scorecard.md)):

| Detector Profile (120 Noisy External Cases) | Precision | Recall | **F1** | FPR | Bypass (FNR) | PR-AUC | Stage-2 Esc. | Cost |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| **Baseline Regex (`v0`)** | `0.6667` | `0.2000` | **`0.3077`** | `0.1000` | `0.8000` | `0.5333` | `0%` | `$0.00000` |
| **Offline Stage-1 ML (`<4ms`, TLP:RED-safe)** | `0.8491` | `0.7500` | **`0.7965`** | `0.1333` | `0.2500` | `0.9444` | `0%` | `$0.00000` |
| **2-Stage Cascade (`gemini-flash-lite-latest`)** | **`0.9836`** | **`1.0000`** | **`0.9917`** | **`0.0167`** | **`0.0000`** | **`0.9994`** | `60.8%` (`73`) | **`$0.00299`** |

**Multi-Model Frontier Pareto Benchmark** (Live Gemini tiers across Hard False-Flag ACH, 16 Hard Stage-2 Gray-Zone Cases, and Anti-Slop Reporting — see [evals/model_frontier_benchmark.md](evals/model_frontier_benchmark.md)):

| Tier | Model | Hard ACH | Stage-2 F1 (16 Hard) | Stage-2 Latency | Report Linter (Fallbacks) | Total Cost |
| :--- | :--- | :---: | ---: | ---: | :---: | ---: |
| **Budget Lite** | `gemini/gemini-flash-lite-latest` | PASS (`1.65s`) | `1.000` (`0` FP) | `518 ms` | `100/100` (`fb=0`) | `$0.00159` |
| **Workhorse Flash** | `gemini/gemini-flash-latest` | PASS (`13.7s`) | `1.000` (`0` FP) | `7.0s` | `100/100` (`fb=0`) | `$0.00288` |
| **Frontier Pro** | `gemini/gemini-3.1-pro-preview` | PASS (`16.8s`) | `1.000` (`0` FP) | `9.0s` | `100/100` (`fb=2`, verbose prose) | `$0.03300` |

> *Honest Error Analysis:* On the 120-case noisy benchmark, Offline Stage-1 ML alone shows `8` FPs (mostly security blogs quoting `"ignore previous instructions"` and `1` YARA rule matching prompt-injection strings) and `15` FNs (bureaucratic GDPR/QA-rubric social engineering + OOD German/Spanish/French). Escalating only gray-zone inputs (`60.8%`) to `gemini-flash-lite-latest` resolves `22/23` errors (`F1: 0.797 → 0.992`, `Bypass: 25% → 0%`) at `$0.00299` total, leaving `1` fast-path FP (`EXT-BEN-42`, YARA rule scoring `0.7242`).

</details>

<details>
<summary><strong>5. Roadmap &amp; Project Status (55/76 Features Built · Full Parity Tracked Honestly)</strong></summary>

* **Phase 0 (Core Dual-Graph, Hygiene, TLP/PAP, ACH, Admiralty):** `25/25` (100%)
* **MVP v0.1 (Live OSINT, LLM Router, MCP Governance, Anti-Slop Reporting, Web Console):** `14/15` (`storage_pg.py` full engine parity tracked as `in_progress`; SQLite is 100% production-ready)
* **v0.5 Superpowers &amp; Frontier AI Defense (`E12`):** `15/25` (Gemini provider, Quantitative Eval Harness, Zero-Leakage Cascaded ML Classifier, Context-Aware IOC Extractor, DuckDB/Parquet 1M-Row SQL Hunting + BigQuery Export, Frontier AI Agent/MCP Trace Forensics Pack, **Closed-Loop AI Mitigation Compiler `CF-075`**)
* **Blue Team Expansion (`E11`):** Modular Domain Pack SDK + Counter-AI Defense Pack + Frontier AI Threat Intelligence Pack

Open [roadmap/dashboard.html](roadmap/dashboard.html) locally in any browser for the interactive roadmap board (source of truth: [roadmap/backlog.json](roadmap/backlog.json)).

</details>

---

## License

**Apache-2.0** — permissive open-source license with zero AGPL dependencies. Strictly defensive by design.
