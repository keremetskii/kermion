---
name: kermion-cti-analyst
description: Evidence-backed passive CTI investigation, advisory auditing, 1M-row AI abuse SQL hunting, and MCP/agent trace forensics powered by Kermion MCP tools (Zero-LLM-Key mode).
---

# Kermion CTI Analyst Workflow Skill

Use this skill whenever the user asks to investigate an indicator (domain, IP, CVE, SHA-256, ASN), audit a threat intelligence report, hunt LLM API logs for AI misuse, or inspect an AI agent/MCP execution trace.

## Core Workflows

### 1. Passive Indicator Triage (`triage_ioc`)
1. Call `check_pivot_hygiene` on the seed indicator.
2. Call `investigate_indicator(seed=..., tlp=..., max_hops=1, run_live_osint=true)`.
3. Call `find_silent_overlaps(investigation_id=...)` to detect cross-campaign history.
4. Formulate 3 competing hypotheses (including 1 Devil's Advocate) and call `evaluate_ach_matrix`.
5. Draft a concise BLUF + Key Judgments citing `[F#]` IDs with defanged IOCs (`[.]`) and verify via `lint_cti_draft` until `passed == true`.
6. Export an interactive HTML dossier or STIX/Sigma bundle via `export_investigation_artifacts` when requested.

### 2. Untrusted Advisory / Report Audit (`audit_advisory`)
1. Call `ingest_advisory_text` on the pasted report first (triggers ML prompt-injection quarantine and context-aware IOC extraction).
2. Report any quarantined prompt-injection attempts explicitly.
3. Enrich key extracted domains/IPs/CVEs passively via `investigate_indicator`.
4. Test whether the advisory conflates separate campaigns using `evaluate_ach_matrix`.
5. Verify your written assessment with `lint_cti_draft`.

### 3. Frontier AI Abuse SQL Hunting (`hunt_ai_abuse`)
1. Call `hunt_ai_telemetry_parquet(parquet_path=..., run_recursive_pivot=true)` (omit `parquet_path` to run the built-in benchmark).
2. Summarize flagged campaigns by MITRE ATLAS ID (`AML.T0024`, `AML.T0054`, `AML.T0048`, `AML.T0040`), call out Hop-1/Hop-2 sleeper accounts found by the recursive CTE, and highlight hard-negative FP rate (`0`).

### 4. AI Agent & MCP Trace Forensics (`audit_agent_trace`)
1. Call `scan_agent_trace(trace_path=...)`.
2. Present findings chronologically by step, map to MITRE ATLAS & DeepMind FSF risk domains, defang observed egress URLs, and list prioritized closed-loop mitigations.
