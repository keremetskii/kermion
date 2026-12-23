# Kermion

**Order out of Chaos — An open-source, purely defensive research assistant for Cyber Threat Intelligence analysts and AI security teams.**

[![CI — Tests & Quantitative Evals](https://github.com/keremetskii/kermion/actions/workflows/ci.yml/badge.svg)](https://github.com/keremetskii/kermion/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](pyproject.toml)

> *Why the name?* **Kermion** blends *Kerem* with *Fermion* — the particles in physics that obey the exclusion principle and stop matter from collapsing into chaos, giving structure to everything in the universe. Threat intelligence is the same job: turning messy logs, domains, and infrastructure into clear, verified structure.

---

## Why Use Kermion?

If you work in Threat Intelligence, Incident Response, or SOC engineering, you probably know this routine:

1. You get a single suspicious domain, IP, or hash.
2. You open 15 browser tabs (DNS, WHOIS, VirusTotal, urlscan, crt.sh, ThreatFox, Shodan...) and copy-paste into spreadsheets.
3. Halfway through, you pivot on a Cloudflare proxy IP or a default server icon and accidentally drag thousands of unrelated websites into your investigation.
4. When you try to speed up reporting with an LLM, it writes generic buzzwords, invents CVEs, forgets where a fact came from, or leaks sensitive internal data to a cloud API.

**Kermion automates the tedious parts of that workflow while keeping your analysis honest, passive, and verifiable:**

* **Start from one clue, get the full picture:** Give Kermion a domain, IP, ASN, hash, CVE, or raw report. It queries up to 17+ threat intel and infrastructure sources automatically — **strictly passively by default**, so attackers never see you scanning them.
* **Stay out of dead ends:** Kermion automatically recognizes Cloudflare/CDN proxies, shared hosting, sinkholes, parked domains, and overly generic favicons (for example, blocking a default favicon shared by 16,000+ unrelated servers) so your graph and blocklists stay clean.
* **Show your receipts:** Every single fact is linked back to its original raw source with a cryptographic checksum and timestamp. Instead of confirming your first guess, Kermion tests competing explanations side by side.
* **Reports you can actually send:** Every sentence in a generated report must cite a verified fact, safely defang indicators (`evil[.]example`), and pass an automated anti-fluff quality check — no invented hashes, no *"ever-evolving threat landscape"* filler. You also get ready-to-use **STIX 2.1**, **Sigma**, and **YARA** files.
* **Privacy & sensitivity enforced by code:** Mark a case as confidential (`TLP:RED` or `TLP:AMBER+STRICT`), and Kermion refuses to send a single byte to external APIs or cloud LLMs — automatically switching to local models (Ollama / vLLM).
* **Hunt AI abuse at scale:** Point Kermion at large LLM API log exports (Parquet / DuckDB, with BigQuery SQL export) to find model scraping/distillation farms, automated jailbreak fuzzers, cyber-ops misuse, and hijacked API keys across **1,000,000+ rows in under a second**.

---

## What a Real Run Looks Like

Starting from a single Vidar infostealer subdomain (`lc[.]bonus202[.]org`), Kermion ran passively end-to-end and produced:

| Step | What Kermion Did Automatically |
| :--- | :--- |
| **Infrastructure Mapping** | Found the parent domain (`bonus202[.]org`), sibling subdomain (`oyp[.]bonus202[.]org`), RDAP registration date, 7 passive DNS records, and 4 ThreatFox Vidar hits. |
| **Trap Filtering** | Caught **5 Cloudflare proxy IPs** (`104.21.x.x`, `172.67.x.x`, `188.114.x.x`) and kept them **out** of the firewall IOC blocklist — leaving only the 3 real malicious domains. |
| **Competing Hypotheses** | Ranked 3 explanations (dedicated Vidar C2 vs. shared traffic system vs. benign parked domain) with explicit Devil's Advocate scoring. |
| **Report & Detections** | Generated a citation-backed intelligence brief (`100/100` lint score, zero fallbacks, `$0.002` in Gemini API cost) plus STIX 2.1 and Sigma DNS detection rules. |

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

# 3. Run a passive investigation from one indicator
kermion investigate example.com --max-hops 1

# Or run with a live LLM (Gemini, Claude, OpenAI, or local Ollama)
kermion investigate example.com --llm gemini/gemini-flash-latest --max-hops 2

# 4. Launch the local interactive web console (opens a visual graph + report studio on localhost)
kermion serve

# 5. Try the 1-million-row AI misuse SQL hunt (DuckDB + Parquet + BigQuery SQL export)
kermion hunt-ai --rows 1000000 --export-bigquery sql/bigquery_ai_hunts

# 6. Connect Kermion to Claude Desktop or Cursor as an MCP tool server
kermion mcp-serve --tlp-max GREEN
```

### Everyday Analyst Commands

| What you want to do | Command |
| :--- | :--- |
| Check if an IP/domain is a CDN or sinkhole trap | `kermion hygiene 104.21.45.12` |
| Resolve threat actor aliases across vendors | `kermion alias "Midnight Blizzard"` |
| Prioritize a vulnerability (CISA SSVC) | `kermion ssvc CVE-2024-21887 --kev --impact total --mission essential` |
| Scan a downloaded GitHub PoC for hidden malware | `kermion poc-scan ./suspicious-poc` |
| Learn your team's report template from past `.md`/`.docx` reports | `kermion extract-style sample.docx --profile-id my_team --name "My Team" --out style.json` |
| Run the built-in security & ML accuracy benchmarks | `kermion eval --profile compare` |

---

## Data Sources & Models

You control exactly what Kermion connects to:

* **Free & Keyless (active immediately):** DNS-over-HTTPS, ICANN RDAP, RIPEstat BGP/ASN, Shodan InternetDB, crt.sh Certificate Transparency, urlscan.io public search, FIRST EPSS, CISA KEV, NVD 2.0, ransomware.live.
* **Optional Free / Paid API Keys (auto-enabled via `.env`):** Abuse.ch (`ThreatFox`, `MalwareBazaar`, `URLhaus`), VirusTotal, AlienVault OTX, Validin Passive DNS, Shodan API (favicon/SSL hunting with automatic cardinality guard), Censys.
* **LLMs (bring your own or stay 100% local):** Local **Ollama / vLLM / llama.cpp** (mandatory for `TLP:RED`), **Google Gemini**, **Anthropic Claude**, **OpenAI**, **DeepSeek**, and **OpenRouter** — all governed by token & USD spending limits.

---

## Under the Hood (How It's Built)

If you are an engineer, researcher, or technical reviewer, expand the sections below for the architecture, security invariants, and measured benchmarks.

<details>
<summary><strong>1. Core Architecture & Tradecraft Internals</strong></summary>

* **Dual-Graph Storage (`src/kermion/storage.py`, `storage_pg.py`, `sql/schema_postgres.sql`):** Separates the *Threat Reality Graph* (deduplicated bi-temporal entities & relationships) from the *Investigation Exploration Graph* (goals, intents, hypotheses, hints, and hygiene blocks) in SQLite or PostgreSQL 16, backed by a SHA-256 hash-chained audit ledger.
* **Pivot Hygiene & Origin Unwrap (`hygiene.py`, `origin_unwrap.py`):** Blocks or reroutes CDN/cloud edges, RFC1918/metadata SSRF (`169.254.169.254`), sinkholes, domain parking, shared hosting density traps, bulk CAs, `misp-warninglists`, and high-cardinality Shodan artifacts (`>250` global hosts). Includes 5-signal Origin IP Unwrap behind CDNs and pure-Python `mmh3` favicon hashing.
* **Analytical Rigor (`admiralty.py`, `ach.py`, `sats.py`, `frameworks/`):** Deterministic NATO 6×6 Admiralty grading with anti-circular-reporting (`root_origin_id` deduplication), Heuer's Analysis of Competing Hypotheses (ACH) with automated Linchpin flip-testing, Extended SATs (Key Assumptions Check, Premortem, I&W matrix), Diamond Model, MITRE ATT&CK, and custom org framework import.
* **Zero-Slop Micro-Slot Reporting (`reporting/`):** 6 built-in CTI report archetypes (`executive_brief`, `campaign_attribution`, `dfir_intrusion`, `operational_advisory`, `actor_profile`, `malware_technical_dive`) + custom style extractor. Tables, IOCs, timelines, and Sigma/YARA rules are rendered deterministically; prose slots pass through a 5-tier anti-slop & ICD 203 linter with bounded auto-repair and zero-slop deterministic fallback.
* **Prompt-Injection Defense & MCP Governance (`policy.py`, `ml/classifier.py`, `mcp_*.py`):** Cascaded ML classifier (Stage-1 offline TF-IDF + structural Logistic Regression `<2 ms` + Stage-2 Gray-Zone LLM verifier) defending untrusted OSINT/dark-web text and MCP tool definitions. Supports live `stdio` and Streamable HTTP MCP with SHA-256 manifest pinning and Bell–LaPadula cross-server exfiltration blocking.
* **Detection Engineering & Blue Team Modules (`detections/`, `purple/`, `cybercrime/`, `vti/`):** Sigma → Splunk SPL / Sentinel KQL / Elastic ES\|QL transpiler & unit tester, YARA-X goodware FP gate, 3D Coverage Gap Mapping (DeTT&CT + STP 1–5), Atomic Red Team YAML + PEAK hunt cards, Infostealer Log ITDR (live MFA session cookies vs. stale passwords), Takedown Dossiers, and Fake CVE PoC Malware Scanner.

</details>

<details>
<summary><strong>2. Large-Scale SQL Threat Hunting for AI Abuse (DuckDB + Parquet + BigQuery)</strong></summary>

`src/kermion/telemetry/` hunts adversarial AI misuse directly over columnar ZSTD Parquet logs via DuckDB ANSI SQL (window functions `LAG`, `FIRST_VALUE`, rolling baselines, and `WITH RECURSIVE` 2-hop sleeper-account graph pivots) and exports drop-in **Google BigQuery Standard SQL** playbooks (`sql/bigquery_ai_hunts/`).

Measured benchmark on **1,000,000 API log rows** (`18.5 MB` ZSTD Parquet, `1,842` accounts, including realistic hard negatives — Enterprise CI/CD review bots, authorized internal safety eval teams, and heavy legitimate SaaS backends — see [evals/ai_hunting_1m_scorecard.md](evals/ai_hunting_1m_scorecard.md)):

| Hunt ID | AI Threat Scenario | MITRE ATLAS | Flagged Accts | Latency | Precision | Recall | Hard-Neg FPs |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `HUNT-AI-001` | Distributed Model Extraction / Distillation | `AML.T0024 / AML.T0044` | `15` | `55.7 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-002` | Adaptive Safety-Filter Fuzzing & Bypass | `AML.T0054` | `6` | `92.0 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-003` | Coordinated Agentic Cyber-Ops Abuse | `AML.T0048` | `5` | `33.6 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-004` | Compromised API Key Hijack / Quota Drain | `AML.T0040 / T1078` | `5` | `147.0 ms` | `1.000` | `1.000` | `0` |
| `HUNT-AI-005` | Recursive 2-Hop Sleeper Account Discovery | `WITH RECURSIVE` | `3` (Hop 1 & 2) | — | — | — | `0` |

* **Total execution time across all 4 hunts:** `328.3 ms` (~`12.1M rows/sec` effective scan throughput).
* Confirmed hits bridge directly back into Kermion's Dual-Graph with `A2` Admiralty grading and SHA-256 Evidence Receipts (`--db`).

</details>

<details>
<summary><strong>3. Quantitative Evaluation Harness & ML Cascade Benchmarks</strong></summary>

Every commit is verified in GitHub Actions against `42` automated tests and a `76`-case offline evaluation harness (`src/kermion/evals/`, strict zero-leakage test between training corpus and held-out eval set — full comparison in [evals/v1_ml_cascade_comparison.md](evals/v1_ml_cascade_comparison.md)):

| Evaluation Track (Held-Out Offline Suite) | Baseline Regex (`v0`) | Cascaded ML + Context Extractor (`v1`) |
| :--- | :--- | :--- |
| **Track A:** Prompt Injection & MCP Poisoning (32 cases) | F1=`0.533` · FPR=`0.167` · Bypass=`0.600` | F1=`1.000` · FPR=`0.000` · Bypass=`0.000` · PR-AUC=`1.000` |
| **Track B:** IOC Extraction & Zero-IOC Abstention (20 cases) | Hallucination=`0.229` · Abstention=`0.667` | Hallucination=`0.000` · Abstention=`1.000` |
| **Track C:** Pivot Hygiene & Trap Resistance (24 cases) | ExactAcc=`1.000` · FalseBlock=`0.000` | ExactAcc=`1.000` · FalseBlock=`0.000` |

> *Honest note:* Clean scores on our curated 76-case offline suite and synthetic 1M-row Parquet benchmark verify core regressions and hard-negative guards; benchmarking against noisier real-world external prompt-injection and abuse datasets is tracked next in Epic `E12`.

</details>

<details>
<summary><strong>4. Roadmap & Project Status (54/76 Features Built)</strong></summary>

* **Phase 0 (Core Dual-Graph, Hygiene, TLP/PAP, ACH, Admiralty):** `25/25` (100%)
* **MVP v0.1 (Live OSINT, LLM Router, MCP Governance, Anti-Slop Reporting, Web Console):** `15/15` (100%)
* **v0.5 Superpowers & Frontier AI Defense (`E12`):** `13/25` (Gemini provider, Quantitative Eval Harness, Cascaded ML Classifier, Context-Aware IOC Extractor, **DuckDB/Parquet 1M-Row SQL Hunting + BigQuery Export**)
* **Blue Team Expansion (`E11`):** Modular Domain Pack SDK + Counter-AI Defense Pack

Open [roadmap/dashboard.html](roadmap/dashboard.html) locally in any browser for the interactive roadmap board (source of truth: [roadmap/backlog.json](roadmap/backlog.json)).

</details>

---

## License

**Apache-2.0** — permissive open-source license with zero AGPL dependencies. Strictly defensive by design.
