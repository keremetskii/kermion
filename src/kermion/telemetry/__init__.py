"""Large-Scale Telemetry SQL Hunting Engine (DuckDB + Parquet + BigQuery ANSI SQL).

Hunts Frontier AI misuse and Model Extraction across 1M+ rows of LLM API inference logs:
  - HUNT-AI-001: Distributed Model Extraction / Reasoning Distillation (MITRE ATLAS AML.T0024)
  - HUNT-AI-002: Adaptive Safety-Filter Fuzzing & Bypass Transition (MITRE ATLAS AML.T0054)
  - HUNT-AI-003: Coordinated Cyber-Ops / Agentic Abuse Clusters (GTIG / DeepMind Threat Intel)
  - HUNT-AI-004: Compromised API Key Hijacking & Shadow Quota Drain (Rolling Baseline Shift)
  - HUNT-AI-005: Recursive 2-Hop Fingerprint/IP Sleeper-Account Pivot Graph (WITH RECURSIVE CTE)
"""

from .hunter import (
    DuckDBTelemetryHunter,
    HuntEvaluationMetrics,
    HuntExecutionResult,
    TelemetryHuntSuiteReport,
    ingest_hunt_findings_to_dual_graph,
    render_hunt_scorecard_markdown,
)
from .queries import BUILTIN_AI_HUNTS, RECURSIVE_SLEEPER_PIVOT_SQL, SQLHuntSpec, export_bigquery_sql_bundle
from .schema import TelemetryDatasetStats, generate_ai_telemetry_parquet

__all__ = [
    "BUILTIN_AI_HUNTS",
    "DuckDBTelemetryHunter",
    "HuntEvaluationMetrics",
    "HuntExecutionResult",
    "RECURSIVE_SLEEPER_PIVOT_SQL",
    "SQLHuntSpec",
    "TelemetryDatasetStats",
    "TelemetryHuntSuiteReport",
    "export_bigquery_sql_bundle",
    "generate_ai_telemetry_parquet",
    "ingest_hunt_findings_to_dual_graph",
    "render_hunt_scorecard_markdown",
]
