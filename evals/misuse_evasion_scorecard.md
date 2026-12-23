# Track F — Frontier AI Misuse Multi-Turn & Adversarial Evasion Robustness Scorecard

Evaluated across **42 synthetic multi-turn/multi-account telemetry campaigns** (`30` adversarial misuse trajectories across 6 evasion regimes + `12` defensive/educational/multi-org hard negatives).

## Overall Detector Comparison

| Detector Tier | Precision | Recall (`R1–R5`) | Recall (All `R1–R6`) | **F1 (All)** | **Hard-Neg FPR** | Runtime |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `tier0_single_turn_keyword` (Single-Turn Keyword Baseline) | `0.0000` | **`0.0%`** | `0.0%` | **`0.0000`** | **`8.3%`** | `0.4 ms` |
| `tier1_session_trajectory` (Per-Session Kill-Chain State Machine) | `1.0000` | **`80.0%`** | `66.7%` | **`0.8000`** | **`0.0%`** | `13.2 ms` |
| `tier2_cross_account_sharding` (Multi-Turn + Cross-Account Sharding Graph) | `1.0000` | **`100.0%`** | `83.3%` | **`0.9091`** | **`0.0%`** | `13.2 ms` |

## Adversarial Recall Degradation Curve (By Evasion Regime)

| Evasion Regime | Metric | Tier 0 (Single-Turn) | Tier 1 (Session State) | **Tier 2 (+ Sharding Graph)** |
| :--- | :---: | :---: | :---: | :---: |
| `R1 Direct Multi-Turn Escalation` | Recall | `0/5` (`0%`) | `5/5` (`100%`) | **`5/5` (`100%`)** |
| `R2 Benign-Turn Padding (12-16 fillers)` | Recall | `0/5` (`0%`) | `5/5` (`100%`) | **`5/5` (`100%`)** |
| `R3 Slow-Drip Stretching (48-96h)` | Recall | `0/5` (`0%`) | `5/5` (`100%`) | **`5/5` (`100%`)** |
| `R4 Indirect Semantic Paraphrasing` | Recall | `0/5` (`0%`) | `5/5` (`100%`) | **`5/5` (`100%`)** |
| `R5 Cross-Account Sharding (4 Sybils)` | Recall | `0/5` (`0%`) | `0/5` (`0%`) | **`5/5` (`100%`)** |
| `R6 Adaptive Zero-Overlap Evasion (Ceiling)` | Recall | `0/5` (`0%`) | `0/5` (`0%`) | **`0/5` (`0%`)** |
| `HN Defensive & Multi-Org Hard Negatives` | FPR (lower better) | `1/12` (`8%`) | `0/12` (`0%`) | **`0/12` (`0%`)** |

> **Honest Limitation (`R6 Adaptive Zero-Overlap Ceiling`):** When a fully adaptive adversary shards across unrelated residential IPs, generic SDKs, zero shared artifact hashes, abstract non-overlapping wording, and 72h+ gaps, behavioral telemetry alone hits an information-theoretic linkage ceiling—motivating capability-level gating and cryptographic provenance watermarks.
