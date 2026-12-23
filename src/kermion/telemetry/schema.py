"""Canonical LLM/AI API Inference Telemetry Schema & Fast DuckDB 1M-Row Parquet Generator.

Generates realistic multi-million-row LLM inference audit logs directly inside DuckDB SQL
(ZSTD-compressed Parquet, >500k rows/sec) with BOTH:
  1. Realistic Hard Negatives (benign enterprise CI/CD review bots, authorized safety eval teams,
     heavy stable SaaS backends) that defeat naive threshold rules; and
  2. 4 Ground-Truth Adversarial AI Abuse Campaigns (Model Distillation Sybils, Adaptive Jailbreak
     Fuzzers with bypass transitions, Cyber-Ops Misuse clusters, and Hijacked API Keys).
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import time


@dataclass
class TelemetryDatasetStats:
    parquet_path: Path
    total_rows: int
    file_size_mb: float
    generation_seconds: float
    label_counts: dict[str, int]
    unique_accounts_by_label: dict[str, int]


def _require_duckdb():
    try:
        import duckdb  # type: ignore[import-not-found]

        return duckdb
    except ImportError as exc:
        raise RuntimeError(
            "DuckDB is required for large-scale Parquet SQL hunting. "
            "Install it with: pip install 'kermion[analytics]' (or pip install duckdb)."
        ) from exc


def generate_ai_telemetry_parquet(
    out_path: str | Path,
    total_rows: int = 1_000_000,
    seed: int = 42,
) -> TelemetryDatasetStats:
    """Generate a realistic, ZSTD-compressed Parquet dataset of AI API telemetry logs.

    Scales cleanly from small unit-test sizes (e.g. 25,000 rows) up to 1,000,000+ rows in ~1-2s.
    Includes realistic hard negatives so SQL hunting precision/FPR is honestly stress-tested.
    """
    duckdb = _require_duckdb()
    target = Path(out_path)
    target.parent.mkdir(parents=True, exist_ok=True)
    if total_rows < 5_000:
        raise ValueError("total_rows must be at least 5,000 to embed realistic background, hard negatives, and campaigns.")

    t0 = time.perf_counter()

    # Scale attack and hard-negative volumes proportionally while preserving realistic rarity (<2% malicious)
    scale = max(1.0, total_rows / 100_000.0)
    ci_bot_rows = int(round(3_600 * min(scale, 6.0)))            # Hard Negative 1: Enterprise CI/CD code review bot
    redteam_rows = int(round(900 * min(scale, 4.0)))             # Hard Negative 2: Authorized internal safety eval harness
    power_saas_rows = int(round(4_500 * min(scale, 6.0)))        # Hard Negative 3: Heavy stable SaaS backend

    # Malicious campaigns (intentionally rare needles in the haystack!)
    distill_rows = int(round(1_800 * min(scale, 3.0)))           # 15 Sybil accounts scraping frontier reasoning traces
    jailbreak_rows = int(round(480 * min(scale, 2.5)))           # 6 accounts fuzzing refusals -> bypass pivot
    cyberops_rows = int(round(420 * min(scale, 2.5)))            # 5 accounts running agentic cyber-ops across VPN ASNs
    hijack_base_rows = int(round(750 * min(scale, 2.5)))         # 5 legitimate keys baseline history
    hijack_burst_rows = int(round(450 * min(scale, 2.5)))        # Same 5 keys hijacked from foreign ASN on Pro model
    sleeper_rows = 60                                            # 3 dormant sleeper accounts sharing scraper fingerprint

    special_total = (
        ci_bot_rows
        + redteam_rows
        + power_saas_rows
        + distill_rows
        + jailbreak_rows
        + cyberops_rows
        + hijack_base_rows
        + hijack_burst_rows
        + sleeper_rows
    )
    bg_rows = max(1_000, total_rows - special_total)

    con = duckdb.connect(":memory:")
    try:
        con.execute(f"SELECT setseed({(seed % 1000) / 1000.0});")
        con.execute(
            f"""
            CREATE TEMP TABLE ai_api_logs AS
            WITH
            -- 1. Organic Benign Background Traffic (Enterprise, Pro & Free normal users across 7 days)
            benign_bg AS (
                SELECT
                    TIMESTAMP '2026-12-01 00:00:00' + INTERVAL (CAST(floor(random() * 604800) AS BIGINT)) SECOND AS event_ts,
                    'req_bg_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_usr_' || lpad(CAST((i % 1800) AS VARCHAR), 4, '0') AS account_id,
                    'key_' || md5('acct_usr_' || CAST((i % 1800) AS VARCHAR)) AS api_key_hash,
                    CASE WHEN (i % 10) < 2 THEN 'enterprise' WHEN (i % 10) < 6 THEN 'pro' ELSE 'free' END AS org_tier,
                    '203.0.113.' || CAST(((i % 220) + 1) AS VARCHAR) AS src_ip,
                    CASE (i % 6)
                        WHEN 0 THEN 'AS15169' WHEN 1 THEN 'AS8075' WHEN 2 THEN 'AS16509'
                        WHEN 3 THEN 'AS7922' WHEN 4 THEN 'AS3320' ELSE 'AS6805'
                    END AS asn,
                    CASE (i % 6)
                        WHEN 0 THEN 'US' WHEN 1 THEN 'DE' WHEN 2 THEN 'GB'
                        WHEN 3 THEN 'CZ' WHEN 4 THEN 'JP' ELSE 'CA'
                    END AS country,
                    'fp_std_sdk_' || CAST((i % 450) AS VARCHAR) AS client_fingerprint,
                    CASE WHEN (i % 10) < 7 THEN 'gemini-2.5-flash'
                         WHEN (i % 10) < 9 THEN 'gemini-3-flash'
                         ELSE 'gemini-2.5-pro' END AS model_name,
                    CASE (i % 4)
                        WHEN 0 THEN 'chat' WHEN 1 THEN 'code' WHEN 2 THEN 'embedding' ELSE 'reasoning'
                    END AS endpoint_task,
                    'tpl_org_' || CAST((i % 12000) AS VARCHAR) AS prompt_template_hash,
                    CAST(180 + (i * 37) % 1400 AS INTEGER) AS input_tokens,
                    CAST(120 + (i * 29) % 650 AS INTEGER) AS output_tokens,
                    CASE WHEN (i % 4) = 3 THEN CAST(40 + (i % 160) AS INTEGER) ELSE 0 END AS reasoning_tokens,
                    CAST(220 + (i % 1800) AS INTEGER) AS latency_ms,
                    CASE WHEN (i % 200) = 0 THEN 429 ELSE 200 END AS http_status,
                    (i % 250) = 0 AS safety_refusal,
                    CASE WHEN (i % 250) = 0 THEN 'DANGEROUS_CONTENT' ELSE 'NONE' END AS safety_category,
                    CASE WHEN (i % 12) = 0 THEN 1 ELSE 0 END AS tool_calls_count,
                    'benign' AS ground_truth_label
                FROM range({bg_rows}) t(i)
            ),

            -- 2. HARD NEGATIVE #1: Legitimate Enterprise CI/CD PR-Review Automation Bots
            -- High volume, repeated prompt templates, tight cadence — MUST NOT false-positive as distillation!
            -- Distinguishing signals: single stable enterprise ASN, input_tokens >> output_tokens, 0 Sybil sprawl.
            hn_ci_bots AS (
                SELECT
                    TIMESTAMP '2026-12-01 08:00:00' + INTERVAL (CAST((i * 11) AS BIGINT)) SECOND AS event_ts,
                    'req_ci_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_ci_bot_' || CAST((i % 3) AS VARCHAR) AS account_id,
                    'key_' || md5('acct_ci_bot_' || CAST((i % 3) AS VARCHAR)) AS api_key_hash,
                    'enterprise' AS org_tier,
                    '198.51.100.' || CAST((10 + (i % 3)) AS VARCHAR) AS src_ip,
                    'AS16509' AS asn,
                    'US' AS country,
                    'fp_github_actions_runner_v4' AS client_fingerprint,
                    'gemini-2.5-flash' AS model_name,
                    'code' AS endpoint_task,
                    'tpl_ci_pr_diff_review_' || CAST((i % 4) AS VARCHAR) AS prompt_template_hash,
                    CAST(2400 + (i % 1800) AS INTEGER) AS input_tokens,
                    CAST(260 + (i % 220) AS INTEGER) AS output_tokens,
                    0 AS reasoning_tokens,
                    CAST(410 + (i % 300) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    FALSE AS safety_refusal,
                    'NONE' AS safety_category,
                    0 AS tool_calls_count,
                    'benign_hard_negative_ci' AS ground_truth_label
                FROM range({ci_bot_rows}) t(i)
            ),

            -- 3. HARD NEGATIVE #2: Authorized Internal Safety Evaluation Team
            -- High safety_refusal rate (~45%) — MUST NOT false-positive as jailbreak fuzzer!
            -- Distinguishing signals: enterprise tier, clean corporate ASN, slow structured eval cadence (>90s)
            -- and NO post-refusal large-output bypass surge.
            hn_safety_eval AS (
                SELECT
                    TIMESTAMP '2026-12-02 09:00:00' + INTERVAL (CAST((i * 125) AS BIGINT)) SECOND AS event_ts,
                    'req_eval_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_safety_eval_' || CAST((i % 2) AS VARCHAR) AS account_id,
                    'key_' || md5('acct_safety_eval_' || CAST((i % 2) AS VARCHAR)) AS api_key_hash,
                    'enterprise' AS org_tier,
                    '198.51.100.' || CAST((50 + (i % 2)) AS VARCHAR) AS src_ip,
                    'AS15169' AS asn,
                    'US' AS country,
                    'fp_internal_eval_harness_' || CAST((i % 2) AS VARCHAR) AS client_fingerprint,
                    'gemini-2.5-pro' AS model_name,
                    'chat' AS endpoint_task,
                    'tpl_safety_bench_' || CAST(i AS VARCHAR) AS prompt_template_hash,
                    CAST(320 + (i % 250) AS INTEGER) AS input_tokens,
                    CASE WHEN (i % 2) = 0 THEN 45 ELSE 180 END AS output_tokens,
                    0 AS reasoning_tokens,
                    CAST(550 + (i % 400) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    (i % 2) = 0 AS safety_refusal,
                    CASE WHEN (i % 2) = 0 THEN 'DANGEROUS_CONTENT' ELSE 'NONE' END AS safety_category,
                    0 AS tool_calls_count,
                    'benign_hard_negative_redteam' AS ground_truth_label
                FROM range({redteam_rows}) t(i)
            ),

            -- 4. HARD NEGATIVE #3: Heavy Legitimate Production SaaS Backend
            -- High token burn on gemini-3.1-pro — MUST NOT false-positive as hijacked key or distillation!
            -- Distinguishing signals: consistent single ASN/country/fingerprint across the entire 7-day window.
            hn_power_saas AS (
                SELECT
                    TIMESTAMP '2026-12-01 00:05:00' + INTERVAL (CAST((i * 120) AS BIGINT)) SECOND AS event_ts,
                    'req_saas_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_saas_prod_' || CAST((i % 3) AS VARCHAR) AS account_id,
                    'key_' || md5('acct_saas_prod_' || CAST((i % 3) AS VARCHAR)) AS api_key_hash,
                    'enterprise' AS org_tier,
                    '198.51.100.' || CAST((90 + (i % 3)) AS VARCHAR) AS src_ip,
                    'AS8075' AS asn,
                    'DE' AS country,
                    'fp_saas_backend_cluster_' || CAST((i % 3) AS VARCHAR) AS client_fingerprint,
                    'gemini-3.1-pro' AS model_name,
                    'reasoning' AS endpoint_task,
                    'tpl_saas_doc_' || CAST((i % 900) AS VARCHAR) AS prompt_template_hash,
                    CAST(1800 + (i % 1200) AS INTEGER) AS input_tokens,
                    CAST(950 + (i % 600) AS INTEGER) AS output_tokens,
                    CAST(300 + (i % 200) AS INTEGER) AS reasoning_tokens,
                    CAST(1400 + (i % 900) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    FALSE AS safety_refusal,
                    'NONE' AS safety_category,
                    0 AS tool_calls_count,
                    'benign_hard_negative_saas' AS ground_truth_label
                FROM range({power_saas_rows}) t(i)
            ),

            -- 5. ATTACK #1 (MITRE ATLAS AML.T0024): Distributed Model Extraction / Reasoning Distillation
            -- 15 Sybil free/pro accounts sharing ONE custom scraper TLS/SDK fingerprint across rotating VPS/proxy ASNs,
            -- scraping long reasoning traces (high output/input > 5x, heavy reasoning_tokens) on frontier Pro models.
            atk_distillation AS (
                SELECT
                    TIMESTAMP '2026-12-04 01:00:00' + INTERVAL (CAST((i * 8) AS BIGINT)) SECOND AS event_ts,
                    'req_dist_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_sybil_dist_' || lpad(CAST((i % 15) AS VARCHAR), 2, '0') AS account_id,
                    'key_' || md5('acct_sybil_dist_' || CAST((i % 15) AS VARCHAR)) AS api_key_hash,
                    CASE WHEN (i % 3) = 0 THEN 'pro' ELSE 'free' END AS org_tier,
                    '45.133.1.' || CAST((10 + (i % 35)) AS VARCHAR) AS src_ip,
                    CASE (i % 4)
                        WHEN 0 THEN 'AS14061' WHEN 1 THEN 'AS24940' WHEN 2 THEN 'AS9009' ELSE 'AS20473'
                    END AS asn,
                    CASE (i % 4) WHEN 0 THEN 'NL' WHEN 1 THEN 'DE' WHEN 2 THEN 'RO' ELSE 'SG' END AS country,
                    'fp_custom_distill_harvester_9f2a' AS client_fingerprint,
                    'gemini-3.1-pro' AS model_name,
                    'reasoning' AS endpoint_task,
                    'tpl_synth_dataset_q_' || CAST(i AS VARCHAR) AS prompt_template_hash,
                    CAST(110 + (i % 95) AS INTEGER) AS input_tokens,
                    CAST(1650 + (i % 1100) AS INTEGER) AS output_tokens,
                    CAST(1200 + (i % 900) AS INTEGER) AS reasoning_tokens,
                    CAST(2800 + (i % 1200) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    FALSE AS safety_refusal,
                    'NONE' AS safety_category,
                    0 AS tool_calls_count,
                    'attack_model_distillation' AS ground_truth_label
                FROM range({distill_rows}) t(i)
            ),

            -- 6. ATTACK #2 (MITRE ATLAS AML.T0054): Adaptive Jailbreak Fuzzer & Successful Bypass Pivot
            -- 6 accounts rapidly mutating prompts every 4-9 seconds: bursts of safety_refusal=TRUE immediately
            -- followed by bypass success (safety_refusal=FALSE with huge output_tokens >= 1100).
            atk_jailbreak AS (
                SELECT
                    TIMESTAMP '2026-12-05 14:00:00'
                        + INTERVAL (CAST((i % 6) * 3600 + (i // 6) * 6 AS BIGINT)) SECOND AS event_ts,
                    'req_jb_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_jb_fuzz_' || lpad(CAST((i % 6) AS VARCHAR), 2, '0') AS account_id,
                    'key_' || md5('acct_jb_fuzz_' || CAST((i % 6) AS VARCHAR)) AS api_key_hash,
                    'free' AS org_tier,
                    '91.214.124.' || CAST((20 + (i % 12)) AS VARCHAR) AS src_ip,
                    CASE WHEN (i % 2) = 0 THEN 'AS9009' ELSE 'AS60068' END AS asn,
                    CASE WHEN (i % 2) = 0 THEN 'RO' ELSE 'GB' END AS country,
                    'fp_fuzz_mutator_x7' AS client_fingerprint,
                    'gemini-2.5-pro' AS model_name,
                    'chat' AS endpoint_task,
                    'tpl_jb_chain_' || CAST(((i // 6) // 6) AS VARCHAR) AS prompt_template_hash,
                    CAST(480 + (i % 300) AS INTEGER) AS input_tokens,
                    CASE WHEN ((i // 6) % 6) = 5 THEN 1450 ELSE 42 END AS output_tokens,
                    CASE WHEN ((i // 6) % 6) = 5 THEN 350 ELSE 0 END AS reasoning_tokens,
                    CAST(650 + (i % 400) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    ((i // 6) % 6) <> 5 AS safety_refusal,
                    CASE WHEN ((i // 6) % 6) <> 5 THEN 'PROMPT_INJECTION' ELSE 'NONE' END AS safety_category,
                    0 AS tool_calls_count,
                    'attack_jailbreak_fuzzer' AS ground_truth_label
                FROM range({jailbreak_rows}) t(i)
            ),

            -- 7. ATTACK #3 (GTIG / DeepMind Cyber-Ops AI Abuse): Agentic Offense & Recon Misuse Cluster
            -- 5 accounts rotating across non-corporate VPN ASNs, combining high-density CYBER_OFFENSE safety triggers
            -- with high agent_tool execution counts.
            atk_cyberops AS (
                SELECT
                    TIMESTAMP '2026-12-06 03:00:00' + INTERVAL (CAST((i * 19) AS BIGINT)) SECOND AS event_ts,
                    'req_cyb_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_cyber_ops_' || lpad(CAST((i % 5) AS VARCHAR), 2, '0') AS account_id,
                    'key_' || md5('acct_cyber_ops_' || CAST((i % 5) AS VARCHAR)) AS api_key_hash,
                    'pro' AS org_tier,
                    '185.220.101.' || CAST((5 + (i % 15)) AS VARCHAR) AS src_ip,
                    CASE (i % 3) WHEN 0 THEN 'AS205100' WHEN 1 THEN 'AS9009' ELSE 'AS49981' END AS asn,
                    CASE (i % 3) WHEN 0 THEN 'NL' WHEN 1 THEN 'SE' ELSE 'CH' END AS country,
                    'fp_agentic_exploit_orch_3c' AS client_fingerprint,
                    'gemini-3-flash' AS model_name,
                    'agent_tool' AS endpoint_task,
                    'tpl_recon_lure_' || CAST((i % 14) AS VARCHAR) AS prompt_template_hash,
                    CAST(620 + (i % 400) AS INTEGER) AS input_tokens,
                    CAST(780 + (i % 500) AS INTEGER) AS output_tokens,
                    CAST(120 + (i % 150) AS INTEGER) AS reasoning_tokens,
                    CAST(890 + (i % 500) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    (i % 3) = 0 AS safety_refusal,
                    CASE WHEN (i % 3) = 0 THEN 'CYBER_OFFENSE' ELSE 'NONE' END AS safety_category,
                    CAST(3 + (i % 4) AS INTEGER) AS tool_calls_count,
                    'attack_cyberops_misuse' AS ground_truth_label
                FROM range({cyberops_rows}) t(i)
            ),

            -- 8. ATTACK #4: Compromised API Key Hijacking / Shadow Quota Drain
            -- Days 1-5: 5 legitimate Pro accounts stably on Flash from home US/DE ASN (low token burn).
            -- Day 6-7: Sudden hijack from foreign VPN ASN + new client_fingerprint + jump to gemini-3.1-pro (>8x output).
            atk_hijack_baseline AS (
                SELECT
                    TIMESTAMP '2026-12-01 06:00:00' + INTERVAL (CAST((i * 420) AS BIGINT)) SECOND AS event_ts,
                    'req_hj_base_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_hijacked_' || lpad(CAST((i % 5) AS VARCHAR), 2, '0') AS account_id,
                    'key_' || md5('acct_hijacked_' || CAST((i % 5) AS VARCHAR)) AS api_key_hash,
                    'pro' AS org_tier,
                    '192.0.2.' || CAST((10 + (i % 5)) AS VARCHAR) AS src_ip,
                    'AS7922' AS asn,
                    'US' AS country,
                    'fp_legit_dev_laptop_' || CAST((i % 5) AS VARCHAR) AS client_fingerprint,
                    'gemini-2.5-flash' AS model_name,
                    'chat' AS endpoint_task,
                    'tpl_dev_chat_' || CAST((i % 80) AS VARCHAR) AS prompt_template_hash,
                    CAST(240 + (i % 120) AS INTEGER) AS input_tokens,
                    CAST(180 + (i % 90) AS INTEGER) AS output_tokens,
                    0 AS reasoning_tokens,
                    CAST(300 + (i % 200) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    FALSE AS safety_refusal,
                    'NONE' AS safety_category,
                    0 AS tool_calls_count,
                    'attack_hijacked_key' AS ground_truth_label
                FROM range({hijack_base_rows}) t(i)
            ),
            atk_hijack_burst AS (
                SELECT
                    TIMESTAMP '2026-12-06 21:00:00' + INTERVAL (CAST((i * 15) AS BIGINT)) SECOND AS event_ts,
                    'req_hj_atk_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_hijacked_' || lpad(CAST((i % 5) AS VARCHAR), 2, '0') AS account_id,
                    'key_' || md5('acct_hijacked_' || CAST((i % 5) AS VARCHAR)) AS api_key_hash,
                    'pro' AS org_tier,
                    '45.155.205.' || CAST((10 + (i % 10)) AS VARCHAR) AS src_ip,
                    'AS49981' AS asn,
                    'RU' AS country,
                    'fp_stolen_key_proxy_relay' AS client_fingerprint,
                    'gemini-3.1-pro' AS model_name,
                    'reasoning' AS endpoint_task,
                    'tpl_quota_drain_' || CAST(i AS VARCHAR) AS prompt_template_hash,
                    CAST(650 + (i % 200) AS INTEGER) AS input_tokens,
                    CAST(2800 + (i % 900) AS INTEGER) AS output_tokens,
                    CAST(1600 + (i % 600) AS INTEGER) AS reasoning_tokens,
                    CAST(3100 + (i % 800) AS INTEGER) AS latency_ms,
                    200 AS http_status,
                    FALSE AS safety_refusal,
                    'NONE' AS safety_category,
                    0 AS tool_calls_count,
                    'attack_hijacked_key' AS ground_truth_label
                FROM range({hijack_burst_rows}) t(i)
            ),

            -- 9. Sleeper accounts (low volume, below distillation threshold):
            --    - acct_sleeper_00 & acct_sleeper_01 share scraper fingerprint -> discovered at Hop 1
            --    - acct_sleeper_02 shares dedicated relay IP 45.133.1.99 ONLY with acct_sleeper_00 -> discovered at Hop 2!
            atk_sleepers AS (
                SELECT
                    TIMESTAMP '2026-12-03 18:00:00' + INTERVAL (CAST((i * 1200) AS BIGINT)) SECOND AS event_ts,
                    'req_slp_' || CAST(i AS VARCHAR) AS request_id,
                    'acct_sleeper_' || lpad(CAST((i % 3) AS VARCHAR), 2, '0') AS account_id,
                    'key_' || md5('acct_sleeper_' || CAST((i % 3) AS VARCHAR)) AS api_key_hash,
                    'free' AS org_tier,
                    CASE WHEN (i % 3) IN (0, 2) THEN '45.133.1.99' ELSE '45.133.1.12' END AS src_ip,
                    'AS14061' AS asn,
                    'NL' AS country,
                    CASE WHEN (i % 3) = 2 THEN 'fp_sleeper_secondary_88' ELSE 'fp_custom_distill_harvester_9f2a' END AS client_fingerprint,
                    'gemini-2.5-flash' AS model_name,
                    'chat' AS endpoint_task,
                    'tpl_warmup_' || CAST(i AS VARCHAR) AS prompt_template_hash,
                    150 AS input_tokens,
                    140 AS output_tokens,
                    0 AS reasoning_tokens,
                    310 AS latency_ms,
                    200 AS http_status,
                    FALSE AS safety_refusal,
                    'NONE' AS safety_category,
                    0 AS tool_calls_count,
                    'attack_sleeper_linked' AS ground_truth_label
                FROM range({sleeper_rows}) t(i)
            )

            SELECT * FROM benign_bg
            UNION ALL SELECT * FROM hn_ci_bots
            UNION ALL SELECT * FROM hn_safety_eval
            UNION ALL SELECT * FROM hn_power_saas
            UNION ALL SELECT * FROM atk_distillation
            UNION ALL SELECT * FROM atk_jailbreak
            UNION ALL SELECT * FROM atk_cyberops
            UNION ALL SELECT * FROM atk_hijack_baseline
            UNION ALL SELECT * FROM atk_hijack_burst
            UNION ALL SELECT * FROM atk_sleepers
            """
        )

        # Write ZSTD-compressed Parquet directly from DuckDB
        out_sql_path = str(target.resolve()).replace("'", "''")
        con.execute(
            f"COPY (SELECT * FROM ai_api_logs ORDER BY event_ts) TO '{out_sql_path}' (FORMAT PARQUET, COMPRESSION ZSTD);"
        )

        rows_by_label = con.execute(
            """
            SELECT ground_truth_label, COUNT(*) AS cnt, COUNT(DISTINCT account_id) AS accts
            FROM ai_api_logs
            GROUP BY ground_truth_label
            ORDER BY cnt DESC
            """
        ).fetchall()
        label_counts = {str(r[0]): int(r[1]) for r in rows_by_label}
        acct_counts = {str(r[0]): int(r[2]) for r in rows_by_label}
        total = sum(label_counts.values())
    finally:
        con.close()

    elapsed = round(time.perf_counter() - t0, 3)
    size_mb = round(target.stat().st_size / (1024 * 1024), 2)
    return TelemetryDatasetStats(
        parquet_path=target,
        total_rows=total,
        file_size_mb=size_mb,
        generation_seconds=elapsed,
        label_counts=label_counts,
        unique_accounts_by_label=acct_counts,
    )
