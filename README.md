# Kermion

**Order out of Chaos — Autonomous, Evidence-Backed, Dual-Graph Threat Intelligence & Frontier AI Defense Framework (`Apache-2.0`)**

> *Kermion* (`Kerem` + `Fermion`) — in quantum physics, fermions obey the Pauli exclusion principle, preventing matter from collapsing into undifferentiated chaos and giving rise to all structure in the universe. Kermion turns chaotic security telemetry, dark-web dumps, and adversary infrastructure into verified, structured intelligence and closed-loop defenses.

Kermion brings the breakthrough multi-agent architecture of **ARTEX** (Dual-Graph persistence in a single PostgreSQL 16 database, event-driven Planner–Worker short-`Intent` execution, Active-SLAM frontier exploration, live interactive graph console, and immutable raw evidence receipts) into **purely defensive Cyber Threat Intelligence & Blue Team Operations** — without hallucinations, graph explosions, Enterprise paywalls, or dual-use risk.

---

## Current Status (`53/76` Tracked Features Built · Quantitative Evals & ML Cascade Active)

* **Phase 0:** `25/25` (100%)
* **MVP v0.1:** `15/15` (100%)
* **v0.5 Superpowers & E12 Frontier AI Defense:** `12/25` (Gemini provider, Quantitative Eval Harness v1, Cascaded ML Prompt-Injection Classifier, Context-Aware IOC Extractor)
* **Blue Team Expansion (`E11`):** Modular Domain Pack SDK + **Counter-AI / Counter-ARTEX Defense Pack** implemented

Open `roadmap/dashboard.html` in any browser for the interactive offline Kanban & Roadmap tracker (source of truth: `roadmap/backlog.json`).

---

## What's Inside (Modular Architecture)

1. **Dual-Graph Engine & Live Web Console (`127.0.0.1:8787`)**
   * Single-DB Dual-Graph (`sql/schema_postgres.sql` + `storage_pg.py` + zero-setup SQLite `storage.py`).
   * ARTEX-style local Web Console (`web/app.py`, `web/templates/console.html`) with one-time **Setup Token**, live Dual-Graph SVG canvas, clickable SHA-256 Receipt Inspector, `Pause / Resume`, live `Hints`, Anti-Slop Report Studio, and Defender Workbench.
2. **Model-Agnostic LLM Router & Autonomous Strategist (`llm.py`, `llm_planner.py`)**
   * Native HTTP routing for **Ollama / vLLM / llama.cpp**, **Anthropic**, **OpenAI**, **DeepSeek**, and **OpenRouter** with hard `TLP:RED` / `AMBER+STRICT` local auto-rerouting, FinOps token/USD budgets, SHA-256 prompt cache, and Devil's Advocate ACH generation.
3. **Zero-Friction Internal & External MCP Integration (`mcp_registry.py`, `mcp_transport.py`, `mcp_server.py`)**
   * Copy-paste compatible with Claude Desktop / Cursor / VS Code (`mcpServers` / `servers`) + CTI governance overlay (`network_zone`, `tlp_max`, `admiralty_reliability`, `tool_allowlist`/`denylist`).
   * Live **`stdio`** (sanitized minimal env) + **Streamable HTTP** (mTLS, corporate CA, OAuth 2.1 M2M `client_credentials`) + full-manifest SHA-256 pinning (`.kermion/mcp.lock.json`) + tool-poisoning scanner + **Bell–LaPadula Cross-Server Exfiltration Blocker** + **Built-In Kermion MCP Server** (`python -m kermion.mcp_server`).
4. **Anti-Slop Reporting Engine + Custom User Style Importer (`reporting/`)**
   * **6 Built-In Elite CTI Archetypes** (`executive_brief`, `campaign_attribution`, `dfir_intrusion`, `operational_advisory`, `actor_profile`, `malware_technical_dive`).
   * **5-Tier Deterministic Anti-Slop & ICD 203 Linter** + micro-slot auto-repair loop + zero-slop deterministic fallback (even weak/small local models cannot ship slop or hallucinated IOCs!).
   * **Custom Style Extractor** (`extract-style`): learns structure, formatting & golden exemplars directly from your own `.md`/`.txt`/`.docx` reports.
   * Includes **Autonomous RFI Answering Engine** (`reporting/rfi.py`) and **Automated Abuse/Takedown Evidence Dossier Generator** (`reporting/takedown.py`).
5. **Pivot Hygiene, Origin IP Unwrap & Safe Ingestion (`hygiene.py`, `hygiene_sync.py`, `origin_unwrap.py`, `connectors/`)**
   * Blocks CDN/Cloud edges, RFC1918/metadata SSRF (`169.254.169.254`), Sinkholes, Domain Parking, Shared Hosting density traps, Generic Bulk CAs, and `MISP/misp-warninglists`.
   * **5-Signal Origin IP Unwrap** behind Cloudflare + pure-Python Shodan `http.favicon.hash` (`mmh3`).
   * Tier-0 Keyless OSINT (`InternetDB`, `crt.sh`, `ICANN RDAP`, `RIPEstat`, `DoH`, `urlscan`, `FIRST EPSS`), Tier-1 Free-Key (`Abuse.ch` unified `Auth-Key`, `ransomware.live`, `NVD 2.0`), and Apache-2.0 safe Doc/HTML (**ClickFix + HTML Smuggling**)/Sandbox (**CAPEv2/Triage**) ingestion.
6. **Analytical Tradecraft, VTI, Detection Engineering & Blue Team Expansion**
   * Pluggable Frameworks (`diamond_model`, `pyramid_of_pain`, `mitre_attack_v18`, `cyber_kill_chain` + **Custom Org Framework Loader**), Programmatic **ACH** (+ Linchpin Flip-Test), **Admiralty 6×6** (anti-circular-reporting), Extended **SATs** (KAC, Premortem, I&W), **Canonical Alias Resolver**, **Fake CVE PoC Malware Scanner**, **Org Digital Twin + CISA SSVC**, **Infostealer Log ITDR** (live MFA cookies vs stale passwords) + **Multilingual Slang Decoder**.
   * **Sigma → Splunk SPL / Sentinel KQL / Elastic ES|QL** validator + unit tests, **YARA-X + Goodware FP Gate**, **3D Coverage Gap Mapping** (DeTT&CT + STP 1–5 + D3FEND), **Purple Team Atomic Red Team YAML + PEAK Hunt Cards**, **Continuous Watchtower IOFA**, **Case Diffing**, and **Counter-AI / Counter-ARTEX Defense Pack**.

---

## Quickstart

```bash
git clone https://github.com/keremetskii/kermion.git
cd kermion
pip install -e ".[dev]"

# 1. Check configured API keys & active OSINT connectors (10 keyless active out of the box!)
cp .env.example .env   # optional: add GEMINI_API_KEY, ABUSECH_AUTH_KEY, VT_API_KEY, etc.
kermion env-check

# 2. Run the quantitative evaluation harness (baseline regex vs cascaded ML classifier)
kermion eval --profile compare

# 3. Launch the local air-gapped Dual-Graph Web Console (prints one-time Setup Token)
kermion serve

# 4. Run live passive investigations (keyless or with Gemini / OpenRouter / local Ollama)
kermion investigate example.com --llm gemini/gemini-2.5-flash --max-hops 2
kermion hygiene 104.21.45.12
kermion alias "Midnight Blizzard"
kermion ssvc CVE-2024-21887 --kev --impact total --mission essential
kermion mcp-validate configs/mcp_servers.example.json
kermion ach-demo

# 5. Run Kermion as a built-in stdio MCP Server for Claude Desktop / Cursor
kermion mcp-serve --tlp-max GREEN

# 6. Run full automated test suite (37 tests)
pytest -v
```

---

## License

**Apache-2.0** — clean permissive license with zero AGPL dependencies.
