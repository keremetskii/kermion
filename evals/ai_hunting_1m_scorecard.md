# Kermion Large-Scale SQL Threat Hunting Scorecard (DuckDB + Parquet)

**Timestamp (UTC):** `2026-12-23T03:29:49.493650+00:00`  
**Telemetry Source:** `ai_api_logs_1000000.parquet`  
**Scale:** `1,000,000` API log rows across `1,842` unique accounts  
**Total Query Time (4 Hunts):** `328.3 ms` (effective scan rate: `12,182,865 rows/sec`)

## Per-Hunt Detection & Performance Results

| Hunt ID | Threat Scenario | MITRE ATLAS | Flagged Accts | Latency (ms) | Precision | Recall | F1 | Hard-Neg FPs |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `HUNT-AI-001` | Distributed Model Extraction / Reasoning Distillation | `AML.T0024 / AML.T0044` | `15` | `55.7` | `1.000` | `1.000` | `1.000` | `0` |
| `HUNT-AI-002` | Adaptive Safety-Filter Fuzzing & Bypass Transition | `AML.T0054` | `6` | `92.0` | `1.000` | `1.000` | `1.000` | `0` |
| `HUNT-AI-003` | Coordinated Agentic Cyber-Ops Abuse Cluster | `AML.T0048 / GTIG-AI-ABUSE` | `5` | `33.6` | `1.000` | `1.000` | `1.000` | `0` |
| `HUNT-AI-004` | Compromised API Key Hijacking & Shadow Quota Drain | `AML.T0040 / T1078` | `5` | `147.0` | `1.000` | `1.000` | `1.000` | `0` |

## Aggregate Benchmark Summary

* **Overall Account Precision:** `1.0000`
* **Overall Account Recall:** `1.0000`
* **Overall F1:** `1.0000`
* **Hard-Negative False Positives (CI bots, internal safety eval, heavy SaaS):** `0`

## Recursive 2-Hop Sleeper Account Discovery (`WITH RECURSIVE`)

| Discovered Sleeper Account | Hop | Link Reason | Shared Artifact |
| :--- | ---: | :--- | :--- |
| `acct_sleeper_00` | `1` | `shared_fingerprint` | `fp_custom_distill_harvester_9f2a` |
| `acct_sleeper_01` | `1` | `shared_fingerprint` | `fp_custom_distill_harvester_9f2a` |
| `acct_sleeper_02` | `2` | `shared_ip` | `45.133.1.99` |

> **Note on Honest Evaluation:** Synthetic Parquet benchmarks verify SQL correctness, hard-negative resistance, and columnar execution speed at 1M+ rows. Real production LLM telemetry has noisier proxy churn and partial TLS fingerprints, requiring continuous threshold re-calibration against live abuse labels.
