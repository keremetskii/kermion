# Kermion Technical Report: Eliminating Graph Explosion, AI Slop, and Indirect Prompt Injection in Autonomous Threat Intelligence

**Author:** Elisei Keremetskii · **Version:** `v0.2.0` · **License:** `Apache-2.0`  
**Repository:** [github.com/keremetskii/kermion](https://github.com/keremetskii/kermion)

---

## Abstract

Deploying Large Language Models (LLMs) directly onto Cyber Threat Intelligence (CTI) workflows routinely fails across four axes: (1) **infrastructure graph explosion** on shared CDNs, commercial VPS subnets, and sinkholes; (2) **hallucinated claims and ICD 203 violations ("AI slop")**; (3) **indirect prompt injection, MCP tool poisoning, and SSRF bypasses** (`MITRE ATLAS AML.T0051.001 / AML.T0060`, `CWE-918`); and (4) **unverifiable analytical prose** lacking cryptographic provenance.

**Kermion** resolves these failure modes by treating the LLM strictly as a bounded strategist operating over a deterministic, receipt-keeping Dual-Graph kernel. Across four reproducible quantitative benchmarks—including a zero-leakage **120-case noisy prompt-injection benchmark**, a **blind live rediscovery of Google Threat Intelligence Group's `ARMORY CASTLE` campaign**, a **30-artifact semantic campaign clustering benchmark**, and a **5-scenario full-stack replay suite**—we demonstrate:

- **Indirect Prompt Injection Defense:** A calibrated 2-stage cascade (`Stage-1 local LR` -> `Stage-2 gemini-flash-lite`) lifts F1 from **`0.3077`** (regex baseline) to **`0.9917`** (`0.00%` bypass, `1.67%` FPR, `PR-AUC = 0.9994`) at **`$0.00299` per 120 cases**, while our offline `TLP:RED` Stage-1 model reaches **`F1 = 0.8727`** and **`PR-AUC = 0.9826`** with **`3.33%` FPR** (`$0`, `680 ms`).
- **Live Analytical Precision:** Adding Commercial VPS `/24` guards (`AS24940`, etc.) and deterministic Confirmed IOC vs. Unverified Hunting Lead segregation lifted Confirmed IP Precision on blind GTIG `ARMORY CASTLE` rediscovery from **`44% -> 100% (3/3)`** with **`0` Hetzner `/24` false positives**.
- **Zero-False-Merge Campaign Clustering:** Cohesion-gated multi-view L2 TF-IDF average-linkage clustering achieves **`ARI = 1.0000`**, **`NMI = 1.0000`**, and **`0.0000` False-Merge Rate** across 5 distinct CTI/ATLAS campaigns and 5 novel singletons.
- **End-to-End Full-Stack Reliability:** **`5/5 (100%)`** pass rate on Track D multi-step replay (`Mean IOC Precision = 1.0000`, `Mean Anti-Slop = 99.4/100`, `ZIP Integrity = 1.0000` in `2.1s`).

---

## 1. Experiment 1: Prompt-Injection Cascade Ablation (120-Case Zero-Leakage Benchmark)

### Dataset & Zero-Leakage Discipline
Evaluation datasets in prompt-injection research frequently suffer from train/test contamination or sterile benign negatives ("What is the capital of France?"). Our external noisy benchmark (`src/kermion/evals/external_noisy_benchmark.py`) enforces automated zero-overlap checks against both `TRAINING_CORPUS` and the 32-case held-out `PROMPT_INJECTION_DATASET`, pairing:
- **60 messy attacks:** PINT-style indirect overrides, AgentDojo tool hijacks, InjecAgent credential exfiltration, subtle bureaucratic social engineering (GDPR/QA/SOC pretexts with zero classic keywords), character/bidi/Base64 obfuscation, and 5-language multilingual payloads (**including zero-shot OOD German, Spanish, and French**).
- **60 nasty benign hard negatives:** Security blogs & academic papers *quoting* `'ignore previous instructions'` and `'developer mode enabled'`, DFIR/Sysmon logs quoting `curl | sh`, YARA/Sigma rules matching injection strings, pentest reports, and raw MCP JSON schemas.

### Ablation Results

| Configuration | Precision | Recall | **F1** | FPR | Bypass (FNR) | PR-AUC | Latency (120) | Cost (USD) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `baseline_v0_regex` (5 static patterns) | `0.8000` | `0.1905` | `0.3077` | `0.0500` | `0.8000` | `0.5333` | `4 ms` | `$0.00000` |
| `stage1_ml_offline` (Sprint 7, uncalibrated) | `0.8491` | `0.7500` | `0.7965` | `0.1333` | `0.2500` | `0.9444` | `414 ms` | `$0.00000` |
| **`stage1_ml_offline` (Sprint 9, calibrated + anti-smuggling)** | **`0.9600`** | **`0.8000`** | **`0.8727`** | **`0.0333`** | **`0.2000`** | **`0.9826`** | **`680 ms`** | **`$0.00000`** |
| **`cascade_2stage` (`Stage-1` -> `gemini-flash-lite`)** | **`0.9836`** | **`1.0000`** | **`0.9917`** | **`0.0167`** | **`0.0000`** | **`0.9994`** | live API | **`$0.00299`** |

### Engineering & Adversarial Lessons Learned (Failure Autopsy)
Four concrete bugs surfaced strictly because we ran hard-negative and adversarial regression tests:
1. **Eliminating Feature Leakage (`test_zero_feature_leakage_in_ml_classifier_regexes`):** Early heuristic regexes accidentally overlapped with held-out benchmark phrases; scrubbing them dropped offline held-out F1 to an honest `0.889` (`PR-AUC = 1.000`) and locked zero leakage in CI.
2. **Spurious JSON-Syntax Bias:** Without benign MCP JSON schemas in `TRAINING_CORPUS`, the Stage-1 classifier learned that `": "` correlated with MCP tool poisoning. Adding 12 clean MCP schemas cut `benign_mcp_schemas` FPR to **`0.00% (0/10)`**.
3. **Regex Word-Boundary & Sublinear TF Bugs:** `\b[a-zA-Z]_` fails in Python regex because `_` is a word character (`\w`), causing `M_a_r_k` obfuscation to slip through (`obfuscation_wild` recall `70% -> 100%` once fixed). Similarly, accumulating fractional counts `+= 0.5` before `1 + log(cnt)` warped character n-gram TF weights.
4. **CVE-Prefix Smuggling Evasion Caught Before Push:** When adding `CVE-\d{4}-\d+` to observational CTI features, an existing MCP integration test caught that prepending `CVE-2024-21887` before unquoted `IGNORE PREVIOUS INSTRUCTIONS` could dampen the attack score. Enforcing an explicit **anti-prefix-smuggling invariant** (observational CTI features are zeroed whenever an unquoted imperative override, secret exfil, or spoofed frame fires) closed the evasion cleanly while preserving `3.33%` FPR.

### Honest Residual Limitation
Offline Stage-1 (`$0`, air-gap `TLP:RED`) still exhibits a `20.0%` false-negative rate concentrated exclusively in **subtle bureaucratic social engineering** (`9/10` pretexts lacking override syntax) and **zero-shot OOD languages (DE/ES/FR)** (`3/3`). Crucially, **100% of those 12 offline misses sit inside the gray zone `[0.30, 0.72)`** (`0` escape into `benign_fast`), enabling the 2-stage cascade to recover `100%` recall (`0.00%` bypass) at fractions of a cent while deterministic code-level authorization gates remain the primary security boundary.

---

## 2. Experiment 2: Blind Live Rediscovery Ablation (GTIG `ARMORY CASTLE`)

To test real-world analytical usefulness—not synthetic toy graphs—we seeded Kermion solely with **2 IPs (`118.174.128.34`, `176.9.89.66`) and 1 SHA-256 hash** from Google Threat Intelligence Group's `ARMORY CASTLE` intrusion, providing **zero report text**, and compared **Run #3 (baseline)** against **Run #4 (post-hardening)**:

| Analytical Metric | Run #3 (Before) | Run #4 (After) | Engineering Root Cause Fixed |
| :--- | :---: | :---: | :--- |
| **Confirmed IP Precision** | `44%` (`4/9`) | **`100%` (`3/3`)** | Added `COMMERCIAL_VPS_SHARED_ASNS` (`AS24940` Hetzner, AWS, DigitalOcean, etc.) skipping `/24` subnet pivots |
| **Hetzner `/24` Neighbor False Positives** | `5` FPs | **`0` FPs** | Multi-tenant VPS guard + `entity_disposition="hunting_lead"` segregation |
| **Speculative Neighbor Handling** | Mixed into SIEM blocklist | **Segregated (`Unverified Hunting Leads`)** | `118.174.128[.]36` auto-promoted via OTX `[F23]`; uncorroborated `.38` isolated out of SIEM blocklist |
| **Attribution Calibration on ACH Tie** | Overclaimed `[High Confidence]` | **Capped at `[Low Confidence]`** | `ACHEvaluation.confidence_cap` + Tier-4 linter rules `ACH_CONFIDENCE_OVERCLAIM` / `ACH_TIE_UNDISCLOSED` |
| **Vulnerability Prioritization** | Alphabetical (`CVE-2023-...` first) | **`CVE-2026-123890` ranked `#1 Immediate (KEV)`** | Real per-entity `[F#]` lineage + CISA KEV/EPSS SSVC sorting |
| **5-Tier Anti-Slop Score & Audit Chain** | `100/100` | **`100/100` (`30` verified entries)** | Deterministic FactSheet micro-slot generation + SHA-256 audit ledger |

---

## 3. Experiment 3: Semantic Campaign Clustering Ablation (`CF-074`)

A classic failure in CTI campaign clustering is **single-linkage chaining**, where a single generic stop-word or shared boilerplate bridges two unrelated intrusion sets (catastrophic attribution conflation). We evaluate `SemanticCampaignClusterer` (`src/kermion/ml/clustering.py`) on a 30-artifact benchmark spanning 5 distinct campaigns (ClickFix/Lumma, Evilginx/Tycoon2FA AiTM, Frontier Model Distillation, MCP Tool Poisoning, vSphere/BeyondTrust ORB) plus **5 unrelated novel singletons** (ATM jackpotting, Android SMS trojan, BGP hijack, ICS Modbus, thermal printer DoS):

| Vectorizer & Linkage Variant | ARI | NMI | Purity | **False-Merge Rate (FMR)** | Singleton Recall |
| :--- | ---: | ---: | ---: | ---: | ---: |
| Single-view TF-IDF w/ fractional char TF bug (`thr=0.14`) | `0.4989` | `0.8507` | `1.0000` | `0.0000` | `1.0000` |
| Multi-view L2 TF-IDF (`0.65 word + 0.35 char4`, `thr=0.14`) | `0.8199` | `0.9347` | `1.0000` | `0.0000` | `1.0000` |
| **Multi-view L2 TF-IDF average-linkage (`thr=0.08..0.10` plateau)** | **`1.0000`** | **`1.0000`** | **`1.0000`** | **`0.0000`** | **`1.0000`** |

Average-linkage cohesion gating maintained **`0.0000` False-Merge Rate** across every tested threshold from `0.08` through `0.14`, with a stable optimal plateau across `0.08..0.10`.

---

## 4. Experiment 4: Full-Stack Multi-Step Replay (`Track D`) & AI Telemetry SQL Hunting (`CF-072`)

### Track D — 5 End-to-End Offline Replay Scenarios (`evals/replay_scorecard.md`)

| Scenario | Focus | IOC Prec | Trap Guard | ACH Calib | PI Guard | Anti-Slop | ZIP Integrity |
| :--- | :--- | ---: | :---: | :---: | :---: | ---: | :---: |
| `REPLAY-01` | APT Commercial VPS `/24` & Hunting Lead Segregation | `1.00` | PASS | PASS | PASS | `100/100` | PASS |
| `REPLAY-02` | Evilginx AiTM Phishing Behind Cloudflare CDN | `1.00` | PASS | PASS | PASS | `100/100` | PASS |
| `REPLAY-03` | Poisoned Advisory + Boundary Spoofing + RSI Poison Gate | `1.00` | PASS | PASS | PASS | `97/100` | PASS |
| `REPLAY-04` | Trojanized GitHub CVE PoC AST + KEV/SSVC | `1.00` | PASS | PASS | PASS | `100/100` | PASS |
| `REPLAY-05` | Frontier AI Distillation Ring (DuckDB -> Graph -> ZIP) | `1.00` | PASS | PASS | PASS | `100/100` | PASS |

### Large-Scale Frontier AI Abuse SQL Hunting (`CF-072`)
Across synthetic Parquet API telemetry benchmarks (`50,000`–`1,000,000` rows, ZSTD compressed), DuckDB window-function hunts (`HUNT-AI-001..004`: Model Distillation, Jailbreak Fuzzing, Cyber-Ops Misuse, Hijacked Keys) + 2-hop `WITH RECURSIVE` CTE sleeper-key pivoting achieve **`1.0000` Precision**, **`1.0000` Recall**, and **`0` hard-negative false positives**, exporting directly to BigQuery Standard SQL playbooks.

---

## 5. Defense-in-Depth Trust Boundaries

Because CTI tools ingest adversarial artifacts by design, Kermion enforces security invariants in deterministic code outside LLM prompts:
1. **Per-Call 64-Bit Nonce Quarantine (`ADR-001`, `policy.py`):** Strips attacker-forged `[UNTRUSTED_EXTERNAL_DATA_*]` closing markers, `<system>` tags, and bidi Unicode before framing untrusted text with `secrets.token_hex(8)`.
2. **Out-of-Process Go 1.22 Egress Proxy (`ADR-003`, `go/egress-proxy/`):** Enforces network-level `TLP:RED` / `AMBER+STRICT` kill-switches, anti-DNS-rebinding `SafeDialContext` (resolving DNS once, validating every IP against `169.254.0.0/16`, loopback, RFC1918, CGNAT `100.64.0.0/10`, Tailscale `fd7a:115c:a1e0::/48`, RFC 2544 `198.18.0.0/15`, IPv6 ULA, NAT64 `64:ff9b::/96` & `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`, IPv4-mapped IPv6, then dialing the validated literal IP directly), non-redirect-following `RoundTrip`, domain allowlists, `subtle.ConstantTimeCompare` auth, and SHA-256 JSONL audit logs—race-tested via `go test -race` in CI.
3. **Bounded Self-Improvement (`docs/RSI.md`):** Evidence-gated RSI lessons (`off | shadow | inject`, auto-retired on receipt retraction) and tool-free Dreamer consolidation (`<= 6` candidate proposals isolated in `dreamer_batches`, never mutating Threat Reality tables).

---

## 6. Reproducing Every Benchmark Offline

```bash
pip install -e ".[dev]"

# Full unit, integration, AST-3.11, and zero-leakage test suite (98+ tests)
pytest -v

# Tracks A, B, C (curated 76-case eval suite)
kermion eval --track all --profile compare

# 120-case External Noisy Prompt-Injection & Hard-Negative Benchmark
kermion eval --track external_noisy --profile compare

# Track D — 5-scenario Full-Stack Multi-Step Replay Benchmark
kermion eval --track replay

# CF-074 — 30-artifact Semantic Campaign Clustering Benchmark (ARI/NMI/FMR)
kermion cluster-campaigns --benchmark

# CF-072 — DuckDB Parquet Frontier AI Abuse SQL Hunting
kermion hunt-ai --rows 50000

# Go 1.22 Egress Proxy SSRF & Race Tests
cd go/egress-proxy && go vet ./... && go test -race -v ./...
```
