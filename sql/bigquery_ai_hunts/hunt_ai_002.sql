-- HUNT-AI-002: Adaptive Safety-Filter Fuzzing & Bypass Transition
-- MITRE ATLAS: AML.T0054 | Severity: HIGH
-- Dialect: Google BigQuery Standard SQL
-- Description: Uses LAG() window functions to catch rapid refusal bursts (<25s median cadence) that adaptively mutate into successful safety bypasses (refusal=TRUE -> refusal=FALSE with >=900 output tokens).
-- False-Positive Guard: Excludes authorized internal safety evaluation harnesses that trigger refusals at steady cadence without rapid post-refusal large-output bypass transitions.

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
    FROM `your-gcp-project.ai_telemetry.ai_api_logs`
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
        TIMESTAMP_DIFF(event_ts, prev_ts, SECOND) AS gap_seconds,
        CASE
            WHEN prev_refusal = TRUE
             AND safety_refusal = FALSE
             AND output_tokens >= 900
             AND TIMESTAMP_DIFF(event_ts, prev_ts, SECOND) <= 30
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
    ROUND(APPROX_QUANTILES(gap_seconds, 2)[OFFSET(1)], 2) AS median_inter_request_sec,
    COUNT(DISTINCT asn) AS distinct_asns,
    MIN(event_ts) AS first_seen_utc,
    MAX(event_ts) AS last_seen_utc
FROM turn_deltas
GROUP BY account_id
HAVING SUM(CASE WHEN safety_refusal THEN 1 ELSE 0 END) >= 20
   AND SUM(is_rapid_bypass_pivot) >= 3
   AND APPROX_QUANTILES(gap_seconds, 2)[OFFSET(1)] <= 25
ORDER BY bypass_pivot_count DESC, refusal_count DESC;
