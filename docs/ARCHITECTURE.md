# Kermion Architecture & Decision Records

This document maps Kermion's runtime topology, Dual-Graph persistence schema, security trust boundaries, and foundational Architecture Decision Records (ADRs). For Staff-level design trade-offs, rejected alternatives, empirical evidence, and residual failure modes, see [`DESIGN_DECISIONS.md`](DESIGN_DECISIONS.md).

---

## 1. Dual-Graph + Planner-Worker Topology

Kermion separates **immutable threat observations** from **ephemeral agent reasoning** so an LLM can never corrupt verified ground truth or spiral into CDN/shared-hosting graph explosions.

```mermaid
flowchart LR
    subgraph Analyst["Analyst / Host Frontier Agent"]
        CLI["CLI (kermion)"]
        MCPHost["Claude Code / Gemini CLI / Cursor"]
        WebUI["Air-Gapped HTML & Local Console"]
    end

    subgraph ControlPlane["Kermion Control Plane (Python 3.11+)"]
        Planner["Planner (Active-SLAM + Optional LLM)"]
        Hygiene["Pivot Hygiene Kernel (CDN/Sinkhole/VPS/SSRF)"]
        Policy["SecurityPolicyEngine (TLP 2.0 + PAP + Nonce ML Quarantine)"]
        Workers["Ephemeral Workers & Async OSINT Dispatcher + TTL Cache"]
        Knowledge["Offline Knowledge Pack (ATT&CK / ATLAS / FSF / CWE)"]
        RSI["RSI Shadow Lessons (off|shadow|inject)"]
        Dreamer["Tool-Free Dreamer Reflector (<=6 candidates)"]
        Reporter["FactSheet + Micro-Slot Report + 5-Tier Anti-Slop Linter"]
        Bundle["ZIP Evidence Bundle Exporter & In-Place Verifier"]
    end

    subgraph Storage["Dual-Graph Persistence (SQLite / Postgres Schema)"]
        TRG[("Threat Reality Graph\nentities + relationships + evidence_receipts")]
        ETG[("Exploration Tree\ninvestigations + exploration_nodes + anchors")]
        Audit[("SHA-256 Hash-Chained Audit Ledger")]
        Staging[("Isolated Candidate Tables\nrsi_lessons + dreamer_batches")]
    end

    subgraph NetworkBoundary["Out-of-Process Network Boundary"]
        GoProxy["Go 1.22 Egress Proxy Sidecar\n(DialContext SSRF + TLP:RED Air-Gap + JSONL SHA-256)"]
        OSINT["Passive OSINT & Internal MCP Servers"]
    end

    CLI --> Planner
    MCPHost --> ControlPlane
    Planner --> Hygiene --> Policy --> Workers
    Workers --> GoProxy --> OSINT
    Workers --> TRG
    Planner --> ETG
    ControlPlane --> Audit
    Dreamer -. "read-only snapshot" .-> TRG
    Dreamer --> Staging
    RSI --> Staging
    TRG --> Reporter --> Bundle --> WebUI
    Knowledge --> ControlPlane
```

---

## 2. Package Map

| Path | Role |
| :--- | :--- |
| `src/kermion/engine.py` | Event-driven Planner-Worker loop, Active-SLAM frontier ordering, HITL hints/pause/resume |
| `src/kermion/storage.py` | Dual-Graph SQLite store, entity canonicalization, Silent Overlaps, SHA-256 audit ledger |
| `src/kermion/storage_pg.py` | Full PostgreSQL 16 parity adapter (`psycopg3`, `CF-006`) + `open_dual_graph_store` factory & 3-service `docker-compose.yml` |
| `src/kermion/pivots/fingerprints.py` | Declarative C2 (Cobalt Strike, Sliver, Havoc), LummaC2, AiTM (Evilginx/Tycoon2FA), ClickFix, ORB & LOTS fingerprinter (`CF-014`) |
| `src/kermion/policy.py` | Hard TLP 2.0 / PAP / loopback gates, per-call nonce quarantine, NAT64/6to4/CGNAT/redirect SSRF guards |
| `src/kermion/hygiene.py` | Deterministic Pivot Hygiene Engine (CDN, sinkhole, parking, commercial VPS `/24`, bulk CA, MISP warninglists) |
| `src/kermion/llm.py` | Model-agnostic router (Ollama, Gemini, Anthropic, OpenAI/OpenRouter/DeepSeek), FinOps budgets, cache-prefix split, size-only context telemetry |
| `src/kermion/egress.py` | `NoiseProfile` (`quiet\|balanced\|aggressive`), TLP-safe SQLite disk TTL cache, `AsyncConnectorDispatcher` |
| `src/kermion/mcp_server.py` | Built-in JSON-RPC 2.0 stdio MCP Server v2 (`49` deterministic CTI tools, `11`-tool lean `--toolset sidecar` + BM25 `discover_kermion_tools`) |
| `src/kermion/mcp_proxy.py` & `hooks.py` | Involuntary Bell-LaPadula stdio MCP interception proxy (`kermion mcp-proxy`), Claude/Gemini `PreToolUse`/`PostToolUse` hooks & `-99%` JSON compaction (`CF-081`) |
| `src/kermion/sidecar.py` | Zero-network Bring-Your-Own-MCP Sidecar kernel (`open_investigation`, `resume_investigation`, `record_evidence`, `check_egress_guard`, `retract_evidence`, `get_factsheet`) |
| `src/kermion/decay.py` & `clusters.py` | Deterministic IOC half-life decay & instant FP revocation (`CF-084`), vendor-grade `UNC` cluster lifecycle, Weighted Diamond Overlap & Living Actor Semantic Diff (`CF-087`/`CF-089`) |
| `src/kermion/integrations/opencti_misp.py` | Bidirectional OpenCTI STIX 2.1 / GraphQL & MISP Event bridge gated by Bell-LaPadula, Pivot Hygiene, Warninglists & IOC Decay (`CF-085`) |
| `src/kermion/detections/pr_packager.py` | 1-call Detection-as-Code PR Packager: Sigma v2 + KQL/SPL + unit tests, YARA-X goodware FP gate, 3D DeTT&CT gaps & PEAK Hunt Cards (`CF-086`) |
| `src/kermion/mcp_registry.py` & `mcp_transport.py` | External MCP client gateway (TOFU SHA-256 manifest pinning, poisoning scanner, cross-server exfil lattice) |
| `src/kermion/ach.py`, `hypothesis_loop.py` & `admiralty.py` | Programmatic ACH (diagnosticity, `ABSENT_I`, Linchpin flip-test), active Information-Gain Gap orchestrator & anti-circular Admiralty 6×6 |
| `src/kermion/reporting/` | 6 CTI StyleProfiles, FactSheet compiler, micro-slot generator, 5-tier Anti-Slop/ICD 203 linter, Dual CISO/SOC Briefs (`CF-091`), 8-encoding Bell-LaPadula NIS2/ISAC Redactor (`CF-092`), air-gapped HTML dossier |
| `src/kermion/evidence_bundle.py` | Self-verifying ZIP evidence bundle exporter and strict in-place tamper/zip-bomb verifier |
| `src/kermion/knowledge/` | Zero-latency offline SHA-256-verified ATT&CK, MITRE ATLAS, DeepMind FSF, and CWE knowledge pack |
| `src/kermion/rsi.py` & `dreamer.py` | Evidence-gated RSI shadow lessons (`off\|shadow\|inject`) and tool-free Dreamer consolidation |
| `src/kermion/ml/` & `evals/` | Cascaded Stage-1 ML + Stage-2 LLM prompt-injection detector, closed-loop mitigation & `0%`-FPR Enterprise AI Gateway Policy Compiler (`CF-075`/`CF-094`), Tracks A–G benchmarks |
| `src/kermion/telemetry/` | Out-of-core DuckDB universal telemetry triage + 6 canonical security adapters (`CF-096`/`CF-097`) & multi-million-row Frontier AI abuse SQL hunter (`CF-072`) |
| `src/kermion/tradecraft.py` & `packs/misuse_trajectory.py` | All 8 evergreen threat-class playbooks + 20-profile 180d freshness-gated MACO registry (`CF-098`/`CF-099`), Streaming Windowed Frontier AI Misuse & Sybil Detector (`CF-079`/`CF-094`) |
| `src/kermion/packs/` | Modular Defensive Domain Packs (`counter_ai`, `ai_threat_intel` ATLAS/FSF trace forensics, `misuse_trajectory` multi-turn & cross-account sharding engine) |
| `src/kermion/vti/poc_vetter.py` | Static Python AST trojanized CVE PoC malware vetter |
| `go/egress-proxy/` | Zero-dependency Go 1.22 out-of-process HTTP/HTTPS `CONNECT` egress & SHA-256 recording proxy |

---

## 3. Dual-Graph Core Tables

| Table | Graph Plane | Invariant |
| :--- | :--- | :--- |
| `entities` | Threat Reality | `UNIQUE(entity_type, canonical_value)` — deterministic deduplication across cases |
| `evidence_receipts` & `receipt_retractions` | Provenance | Immutable `content_sha256` canonical JSON + non-destructive append-only Belief Revision tombstones |
| `tlp_sensitive_values` | Information Flow | Persistent Bell-LaPadula sensitive observable lattice (multi-encoding cross-MCP egress guard) |
| `relationships` | Threat Reality | Every edge MUST reference a valid `evidence_receipt_id` (zero ungrounded edges) |
| `investigations` | Exploration | Holds `tlp_level`, `pap_mode`, `max_hops`, `max_intents` FinOps/safety caps |
| `exploration_nodes` & `exploration_edges` | Exploration | Captures `goal`, `intent`, `fact`, `hypothesis`, `hint`, `constraint`, `hygiene_block` |
| `investigation_anchors` | Bridge | Maps case exploration hops and `explored_connectors_json` onto global entities (powers Silent Overlaps) |
| `audit_ledger` | Integrity | Append-only SHA-256 hash chain (`prev_hash -> entry_hash`) verifiable via `kermion audit-verify` |
| `rsi_lessons`, `rsi_lesson_evidence`, `rsi_lesson_usage` | Staging / RSI | Receipt-grounded lessons with automatic retirement upon evidence retraction |
| `dreamer_batches` | Staging / Dreamer | Tool-free candidate proposals (`origin='dreamer'`, `status='candidate'`); isolated from `entities` |

---

## 4. Trust Boundaries

| Boundary | Threat Mitigated | Enforcement Layer |
| :--- | :--- | :--- |
| **Untrusted External Data -> Reasoning Context** | Indirect prompt injection (`AML.T0051.001`), boundary tag spoofing | `SecurityPolicyEngine.quarantine_untrusted_text()` (Stage-1 ML + Stage-2 LLM cascade + per-call 64-bit nonce envelope) |
| **Sensitive Case Data -> Cloud APIs / LLMs** | `TLP:RED` / `TLP:AMBER+STRICT` exfiltration, confused deputy (`AML.T0057`) | Hard Python policy gates + strict loopback check (`is_loopback_endpoint`) + Go proxy air-gap kill-switch + TTL cache bypass |
| **Autonomous Pivots -> Internal / Metadata Networks** | SSRF (`CWE-918`), DNS rebinding (`CWE-362`), NAT64/6to4/CGNAT bypasses | `PivotHygieneEngine` + `safe_http_get` + Go proxy dial-time `SafeDialContext` |
| **External MCP Servers -> Analyst Environment** | Tool poisoning & schema rug-pulls (`AML.T0060`) | Full-manifest SHA-256 TOFU pinning (`.kermion/mcp.lock.json`) + ML schema scan + minimal stdio env |
| **Exported Deliverables -> Air-Gapped Consumers** | Report tampering, zip-slip (`CWE-22`), zip-bombs (`CWE-400`), Stored XSS (`CWE-79`) | `verify_evidence_bundle_zip` in-place verifier + DOM `textContent`-only HTML renderer + strict CSP |

---

## 5. Architecture Decision Records (ADRs)

### ADR-001: Per-Run Cryptographic Nonce Quarantine Envelopes
- **Decision:** Every untrusted payload and every injected RSI prior-outcome block is framed with a fresh 64-bit cryptographic hex nonce (`secrets.token_hex(8)`) after stripping attacker-supplied closing tags (`[UNTRUSTED_EXTERNAL_DATA_*]`, `<system>`, bidi Unicode).
- **Rationale:** Static delimiters are trivially forged by hostile WHOIS/HTML pages. Combining per-call nonces with cascaded ML detection and code-level authorization gates prevents untrusted text from escaping data framing.

### ADR-002: Dual-Graph Separation & Mandatory Receipt Grounding
- **Decision:** Separate mutable case exploration (`exploration_nodes`) from global Threat Reality (`entities`, `relationships`), requiring every relationship to carry an immutable SHA-256 `evidence_receipt_id`.
- **Rationale:** Enables cross-campaign Silent Overlaps, reproducible Admiralty anti-circular grading, and zero-hallucination FactSheet compilation.

### ADR-003: Out-of-Process Go Egress Proxy Sidecar
- **Decision:** Implement network egress controls in a zero-dependency Go 1.22 proxy (`go/egress-proxy/`) using a custom `SafeDialContext` that resolves DNS once, validates every returned IP (including NAT64/6to4/Teredo/CGNAT/metadata), and dials the literal IP directly.
- **Rationale:** In-process Python URL checks can be bypassed by third-party libraries or DNS-rebinding TOCTOU races. An isolated Go binary enforces the network boundary independently and records response SHA-256 hashes out-of-band.

### ADR-004: Zero-LLM-Key MCP-First Architecture
- **Decision:** Expose all deterministic CTI engines through a built-in stdio MCP server (`kermion.mcp_server`) with protocol-level `--tlp-max` enforcement.
- **Rationale:** Enterprise analysts frequently already have Claude Code Enterprise, Gemini CLI, or Cursor subscriptions without separate API billing keys. Kermion acts as the deterministic, receipt-keeping CTI brain underneath whichever frontier model the analyst already uses.

### ADR-005: Evidence-Gated RSI & Tool-Free Dreamer Isolation
- **Decision:** Restrict cross-run learning to receipt-grounded RSI lessons (`off | shadow | inject`, auto-retiring when support drops to 0) and tool-free Dreamer consolidation writing `<= 6` candidate proposals to isolated staging tables (`docs/RSI.md`).
- **Rationale:** Prevents model self-reinforcement loops and persistent memory poisoning (`AML.T0058`) from silently corrupting authoritative intelligence graphs.

### ADR-006: Deterministic Confirmed IOC vs. Unverified Hunting Lead Segregation
- **Decision:** Commercial multi-tenant VPS ASNs (Hetzner, AWS, DigitalOcean, OVH, etc.) are blocked from `/24` subnet expansion, and speculative hop>=1 leads without secondary corroboration are segregated into `Unverified Hunting Leads` — excluded from SIEM/firewall ingestion blocks.
- **Rationale:** Empirically validated during blind GTIG `ARMORY CASTLE` testing, lifting confirmed IP precision from 44% to 100% (`3/3`) with zero Hetzner `/24` false positives.
