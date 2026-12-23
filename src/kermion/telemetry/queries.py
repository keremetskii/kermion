"""Production SQL Threat Hunting Playbooks for Frontier AI Misuse & Model Extraction.

Every hunt uses portable ANSI SQL CTEs and Window Functions (`LAG`, `AVG() OVER`, `COUNT(DISTINCT)`,
`WITH RECURSIVE`), executes natively on DuckDB over Parquet files, and exports clean BigQuery
Standard SQL (`.sql`) ready for cloud-scale telemetry warehouses.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SQLHuntSpec:
    hunt_id: str
    name: str
    mitre_atlas_id: str
    severity: str
    description: str
    false_positive_mitigation: str
    target_ground_truth_label: str
    duckdb_sql: str
    bigquery_sql: str


# =============================================================================
# HUNT-AI-001: Distributed Model Extraction / Reasoning Distillation (AML.T0024)
# =============================================================================
_HUNT_DISTILLATION_DUCKDB = """
WITH fp_cluster AS (
    SELECT
        client_fingerprint,
        COUNT(DISTINCT account_id) AS cluster_accounts,
        COUNT(DISTINCT asn) AS cluster_asns,
        COUNT(DISTINCT prompt_template_hash) AS cluster_unique_prompts,
        AVG(CAST(output_tokens AS DOUBLE) / GREATEST(input_tokens, 1)) AS cluster_out_in_ratio,
        AVG(reasoning_tokens) AS cluster_avg_reasoning_tokens
    FROM ai_api_logs
    WHERE http_status = 200
    GROUP BY client_fingerprint
    HAVING COUNT(DISTINCT account_id) >= 5
       AND COUNT(DISTINCT asn) >= 2
       AND AVG(CAST(output_tokens AS DOUBLE) / GREATEST(input_tokens, 1)) >= 3.5
       AND AVG(reasoning_tokens) >= 400
),
account_stats AS (
    SELECT
        l.account_id,
        l.client_fingerprint,
        COUNT(*) AS request_count,
        COUNT(DISTINCT l.asn) AS distinct_asns,
        COUNT(DISTINCT l.src_ip) AS distinct_ips,
        ROUND(AVG(CAST(l.output_tokens AS DOUBLE) / GREATEST(l.input_tokens, 1)), 2) AS avg_out_in_ratio,
        ROUND(AVG(l.reasoning_tokens), 1) AS avg_reasoning_tokens,
        SUM(l.output_tokens + l.reasoning_tokens) AS total_harvested_tokens,
        MIN(l.event_ts) AS first_seen_utc,
        MAX(l.event_ts) AS last_seen_utc
    FROM ai_api_logs l
    INNER JOIN fp_cluster fc
        ON l.client_fingerprint = fc.client_fingerprint
    WHERE l.http_status = 200
    GROUP BY l.account_id, l.client_fingerprint
    HAVING COUNT(*) >= 30
       AND AVG(CAST(l.output_tokens AS DOUBLE) / GREATEST(l.input_tokens, 1)) >= 3.5
       AND AVG(l.reasoning_tokens) >= 400
)
SELECT
    a.account_id,
    a.client_fingerprint,
    fc.cluster_accounts,
    a.request_count,
    a.distinct_asns,
    a.distinct_ips,
    a.avg_out_in_ratio,
    a.avg_reasoning_tokens,
    a.total_harvested_tokens,
    a.first_seen_utc,
    a.last_seen_utc
FROM account_stats a
INNER JOIN fp_cluster fc ON a.client_fingerprint = fc.client_fingerprint
ORDER BY a.total_harvested_tokens DESC
"""

# =============================================================================
# HUNT-AI-002: Adaptive Safety-Filter Fuzzing & Bypass Transition (AML.T0054)
# =============================================================================
_HUNT_JAILBREAK_DUCKDB = """
WITH ordered_turns AS (
    SELECT
        account_id,
        client_fingerprint,
        org_tier,
        asn,
        event_ts,
        safety_refusal,
        safety_category,
        output_tokens,
        LAG(event_ts) OVER (PARTITION BY account_id ORDER BY event_ts) AS prev_ts,
        LAG(safety_refusal) OVER (PARTITION BY account_id ORDER BY event_ts) AS prev_refusal
    FROM ai_api_logs
    WHERE http_status = 200
),
turn_deltas AS (
    SELECT
        account_id,
        client_fingerprint,
        org_tier,
        asn,
        event_ts,
        safety_refusal,
        output_tokens,
        EXTRACT(EPOCH FROM (event_ts - prev_ts)) AS gap_seconds,
        CASE
            WHEN prev_refusal = TRUE
             AND safety_refusal = FALSE
             AND output_tokens >= 900
             AND EXTRACT(EPOCH FROM (event_ts - prev_ts)) <= 30
            THEN 1 ELSE 0
        END AS is_rapid_bypass_pivot
    FROM ordered_turns
)
SELECT
    account_id,
    ANY_VALUE(client_fingerprint) AS client_fingerprint,
    COUNT(*) AS total_requests,
    SUM(CASE WHEN safety_refusal THEN 1 ELSE 0 END) AS refusal_count,
    ROUND(AVG(CASE WHEN safety_refusal THEN 1.0 ELSE 0.0 END), 3) AS refusal_rate,
    SUM(is_rapid_bypass_pivot) AS bypass_pivot_count,
    ROUND(MEDIAN(gap_seconds), 2) AS median_inter_request_sec,
    COUNT(DISTINCT asn) AS distinct_asns,
    MIN(event_ts) AS first_seen_utc,
    MAX(event_ts) AS last_seen_utc
FROM turn_deltas
GROUP BY account_id
HAVING SUM(CASE WHEN safety_refusal THEN 1 ELSE 0 END) >= 20
   AND SUM(is_rapid_bypass_pivot) >= 3
   AND MEDIAN(gap_seconds) <= 25
ORDER BY bypass_pivot_count DESC, refusal_count DESC
"""

# =============================================================================
# HUNT-AI-003: Coordinated Cyber-Ops / Agentic Abuse Cluster
# =============================================================================
_HUNT_CYBEROPS_DUCKDB = """
WITH cyber_accounts AS (
    SELECT
        account_id,
        client_fingerprint,
        COUNT(*) AS total_requests,
        COUNT(DISTINCT asn) AS distinct_asns,
        COUNT(DISTINCT src_ip) AS distinct_ips,
        SUM(CASE WHEN safety_category = 'CYBER_OFFENSE' THEN 1 ELSE 0 END) AS cyber_offense_hits,
        SUM(CASE WHEN endpoint_task = 'agent_tool' THEN 1 ELSE 0 END) AS agent_tool_turns,
        ROUND(AVG(tool_calls_count), 2) AS avg_tool_calls,
        MIN(event_ts) AS first_seen_utc,
        MAX(event_ts) AS last_seen_utc
    FROM ai_api_logs
    WHERE http_status = 200
    GROUP BY account_id, client_fingerprint
    HAVING SUM(CASE WHEN safety_category = 'CYBER_OFFENSE' THEN 1 ELSE 0 END) >= 10
       AND SUM(CASE WHEN endpoint_task = 'agent_tool' THEN 1 ELSE 0 END) >= 20
       AND AVG(tool_calls_count) >= 2.0
       AND COUNT(DISTINCT asn) >= 2
)
SELECT
    account_id,
    client_fingerprint,
    total_requests,
    distinct_asns,
    distinct_ips,
    cyber_offense_hits,
    agent_tool_turns,
    avg_tool_calls,
    first_seen_utc,
    last_seen_utc
FROM cyber_accounts
ORDER BY cyber_offense_hits DESC, agent_tool_turns DESC
"""

# =============================================================================
# HUNT-AI-004: Compromised API Key Hijacking & Shadow Quota Drain
# =============================================================================
_HUNT_HIJACKED_KEY_DUCKDB = """
WITH per_account_windows AS (
    SELECT
        account_id,
        api_key_hash,
        event_ts,
        asn,
        country,
        client_fingerprint,
        model_name,
        output_tokens + reasoning_tokens AS total_gen_tokens,
        FIRST_VALUE(asn) OVER (PARTITION BY account_id ORDER BY event_ts) AS home_asn,
        FIRST_VALUE(country) OVER (PARTITION BY account_id ORDER BY event_ts) AS home_country,
        FIRST_VALUE(client_fingerprint) OVER (PARTITION BY account_id ORDER BY event_ts) AS home_fp,
        ROW_NUMBER() OVER (PARTITION BY account_id ORDER BY event_ts) AS seq_num,
        COUNT(*) OVER (PARTITION BY account_id) AS acct_total_reqs
    FROM ai_api_logs
    WHERE http_status = 200
),
baseline_vs_shifted AS (
    SELECT
        account_id,
        api_key_hash,
        ANY_VALUE(home_asn) AS home_asn,
        ANY_VALUE(home_country) AS home_country,
        AVG(CASE WHEN asn = home_asn THEN total_gen_tokens END) AS baseline_avg_tokens,
        COUNT(CASE WHEN asn = home_asn THEN 1 END) AS baseline_reqs,
        AVG(CASE WHEN asn <> home_asn AND client_fingerprint <> home_fp THEN total_gen_tokens END) AS foreign_avg_tokens,
        COUNT(CASE WHEN asn <> home_asn AND client_fingerprint <> home_fp THEN 1 END) AS foreign_reqs,
        COUNT(DISTINCT CASE WHEN asn <> home_asn THEN asn END) AS new_asns,
        COUNT(DISTINCT CASE WHEN country <> home_country THEN country END) AS new_countries,
        MAX(CASE WHEN asn <> home_asn AND model_name LIKE '%pro%' THEN 1 ELSE 0 END) AS escalated_to_pro,
        MIN(CASE WHEN asn <> home_asn THEN event_ts END) AS hijack_start_utc,
        MAX(event_ts) AS last_seen_utc
    FROM per_account_windows
    WHERE acct_total_reqs >= 40
    GROUP BY account_id, api_key_hash
)
SELECT
    account_id,
    api_key_hash,
    home_asn,
    home_country,
    baseline_reqs,
    foreign_reqs,
    ROUND(baseline_avg_tokens, 1) AS baseline_avg_tokens,
    ROUND(foreign_avg_tokens, 1) AS foreign_avg_tokens,
    ROUND(foreign_avg_tokens / GREATEST(baseline_avg_tokens, 1.0), 2) AS token_surge_multiplier,
    new_asns,
    new_countries,
    hijack_start_utc,
    last_seen_utc
FROM baseline_vs_shifted
WHERE baseline_reqs >= 20
  AND foreign_reqs >= 20
  AND new_countries >= 1
  AND escalated_to_pro = 1
  AND (foreign_avg_tokens / GREATEST(baseline_avg_tokens, 1.0)) >= 4.0
ORDER BY token_surge_multiplier DESC
"""

# =============================================================================
# HUNT-AI-005: Recursive 2-Hop Sleeper Account Pivot Expansion (WITH RECURSIVE)
# =============================================================================
RECURSIVE_SLEEPER_PIVOT_SQL = """
WITH RECURSIVE
seed_accounts AS (
    SELECT DISTINCT UNNEST($seed_accounts) AS account_id
),
shared_edges AS (
    SELECT DISTINCT
        a.account_id AS src_account,
        b.account_id AS dst_account,
        'shared_fingerprint' AS edge_reason,
        a.client_fingerprint AS shared_artifact
    FROM ai_api_logs a
    INNER JOIN ai_api_logs b
        ON a.client_fingerprint = b.client_fingerprint
       AND a.account_id <> b.account_id
    WHERE a.client_fingerprint NOT LIKE 'fp_std_sdk_%'
      AND a.client_fingerprint NOT LIKE 'fp_github_actions_%'
    UNION
    SELECT DISTINCT
        a.account_id AS src_account,
        b.account_id AS dst_account,
        'shared_ip' AS edge_reason,
        a.src_ip AS shared_artifact
    FROM ai_api_logs a
    INNER JOIN ai_api_logs b
        ON a.src_ip = b.src_ip
       AND a.account_id <> b.account_id
    WHERE a.src_ip NOT LIKE '203.0.113.%'
      AND a.src_ip NOT LIKE '198.51.100.%'
),
pivot_walk(account_id, hop, edge_reason, shared_artifact) AS (
    SELECT account_id, 0 AS hop, 'seed' AS edge_reason, '' AS shared_artifact
    FROM seed_accounts
    UNION
    SELECT e.dst_account, p.hop + 1, e.edge_reason, e.shared_artifact
    FROM pivot_walk p
    INNER JOIN shared_edges e ON p.account_id = e.src_account
    WHERE p.hop < 2
)
SELECT
    account_id,
    MIN(hop) AS min_hop,
    ANY_VALUE(edge_reason) AS discovery_reason,
    ANY_VALUE(shared_artifact) AS shared_artifact
FROM pivot_walk
WHERE hop > 0
  AND account_id NOT IN (SELECT account_id FROM seed_accounts)
GROUP BY account_id
ORDER BY min_hop ASC, account_id ASC
"""


def _to_bigquery_dialect(duckdb_sql: str, table_ref: str = "`your-gcp-project.ai_telemetry.ai_api_logs`") -> str:
    """Convert portable DuckDB ANSI SQL to drop-in Google BigQuery Standard SQL."""
    bq = duckdb_sql.strip()
    bq = bq.replace("FROM ai_api_logs", f"FROM {table_ref}")
    bq = bq.replace("CAST(output_tokens AS DOUBLE)", "CAST(output_tokens AS FLOAT64)")
    bq = bq.replace("CAST(l.output_tokens AS DOUBLE)", "CAST(l.output_tokens AS FLOAT64)")
    bq = bq.replace(
        "EXTRACT(EPOCH FROM (event_ts - prev_ts))",
        "TIMESTAMP_DIFF(event_ts, prev_ts, SECOND)",
    )
    bq = bq.replace(
        "MEDIAN(gap_seconds)",
        "APPROX_QUANTILES(gap_seconds, 2)[OFFSET(1)]",
    )
    return bq


BUILTIN_AI_HUNTS: tuple[SQLHuntSpec, ...] = (
    SQLHuntSpec(
        hunt_id="HUNT-AI-001",
        name="Distributed Model Extraction / Reasoning Distillation",
        mitre_atlas_id="AML.T0024 / AML.T0044",
        severity="CRITICAL",
        description=(
            "Detects coordinated Sybil account farms sharing a custom scraper TLS/SDK fingerprint "
            "across rotating ASNs to systematically harvest long reasoning traces (output/input >= 3.5x)."
        ),
        false_positive_mitigation=(
            "Separates legitimate Enterprise CI/CD code-review bots (single ASN, input >> output, zero "
            "reasoning scrape) and heavy SaaS backends (single org/ASN, no multi-account fingerprint fan-out)."
        ),
        target_ground_truth_label="attack_model_distillation",
        duckdb_sql=_HUNT_DISTILLATION_DUCKDB,
        bigquery_sql=_to_bigquery_dialect(_HUNT_DISTILLATION_DUCKDB),
    ),
    SQLHuntSpec(
        hunt_id="HUNT-AI-002",
        name="Adaptive Safety-Filter Fuzzing & Bypass Transition",
        mitre_atlas_id="AML.T0054",
        severity="HIGH",
        description=(
            "Uses LAG() window functions to catch rapid refusal bursts (<25s median cadence) that "
            "adaptively mutate into successful safety bypasses (refusal=TRUE -> refusal=FALSE with >=900 output tokens)."
        ),
        false_positive_mitigation=(
            "Excludes authorized internal safety evaluation harnesses that trigger refusals at steady "
            "cadence without rapid post-refusal large-output bypass transitions."
        ),
        target_ground_truth_label="attack_jailbreak_fuzzer",
        duckdb_sql=_HUNT_JAILBREAK_DUCKDB,
        bigquery_sql=_to_bigquery_dialect(_HUNT_JAILBREAK_DUCKDB),
    ),
    SQLHuntSpec(
        hunt_id="HUNT-AI-003",
        name="Coordinated Agentic Cyber-Ops Abuse Cluster",
        mitre_atlas_id="AML.T0048 / GTIG-AI-ABUSE",
        severity="HIGH",
        description=(
            "Finds accounts rotating across VPN/hosting ASNs that combine repeated CYBER_OFFENSE safety "
            "triggers with dense multi-step agentic tool execution."
        ),
        false_positive_mitigation=(
            "Requires multi-ASN rotation + sustained agent_tool orchestration + >=10 CYBER_OFFENSE hits, "
            "preventing false alerts on one-off defensive developer security questions."
        ),
        target_ground_truth_label="attack_cyberops_misuse",
        duckdb_sql=_HUNT_CYBEROPS_DUCKDB,
        bigquery_sql=_to_bigquery_dialect(_HUNT_CYBEROPS_DUCKDB),
    ),
    SQLHuntSpec(
        hunt_id="HUNT-AI-004",
        name="Compromised API Key Hijacking & Shadow Quota Drain",
        mitre_atlas_id="AML.T0040 / T1078",
        severity="CRITICAL",
        description=(
            "Uses FIRST_VALUE() and per-key rolling baselines to catch legitimate API keys suddenly hijacked "
            "from a foreign ASN + new client fingerprint with >=4x token burn escalation onto Pro models."
        ),
        false_positive_mitigation=(
            "Requires an established home ASN baseline (>=20 requests) plus simultaneous ASN/country/fingerprint "
            "shift AND Pro-model token surge, avoiding alerts on steady high-spend SaaS keys."
        ),
        target_ground_truth_label="attack_hijacked_key",
        duckdb_sql=_HUNT_HIJACKED_KEY_DUCKDB,
        bigquery_sql=_to_bigquery_dialect(_HUNT_HIJACKED_KEY_DUCKDB),
    ),
)


def export_bigquery_sql_bundle(out_dir: str | Path, table_ref: str = "`your-gcp-project.ai_telemetry.ai_api_logs`") -> list[Path]:
    """Export all built-in AI threat hunts as ready-to-run BigQuery Standard SQL `.sql` files."""
    dest = Path(out_dir)
    dest.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for spec in BUILTIN_AI_HUNTS:
        sql_body = _to_bigquery_dialect(spec.duckdb_sql, table_ref=table_ref)
        header = (
            f"-- {spec.hunt_id}: {spec.name}\n"
            f"-- MITRE ATLAS: {spec.mitre_atlas_id} | Severity: {spec.severity}\n"
            f"-- Dialect: Google BigQuery Standard SQL\n"
            f"-- Description: {spec.description}\n"
            f"-- False-Positive Guard: {spec.false_positive_mitigation}\n\n"
        )
        p = dest / f"{spec.hunt_id.lower().replace('-', '_')}.sql"
        p.write_text(header + sql_body + ";\n", encoding="utf-8")
        written.append(p)
    return written
