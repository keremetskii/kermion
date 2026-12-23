-- HUNT-AI-004: Compromised API Key Hijacking & Shadow Quota Drain
-- MITRE ATLAS: AML.T0040 / T1078 | Severity: CRITICAL
-- Dialect: Google BigQuery Standard SQL
-- Description: Uses FIRST_VALUE() and per-key rolling baselines to catch legitimate API keys suddenly hijacked from a foreign ASN + new client fingerprint with >=4x token burn escalation onto Pro models.
-- False-Positive Guard: Requires an established home ASN baseline (>=20 requests) plus simultaneous ASN/country/fingerprint shift AND Pro-model token surge, avoiding alerts on steady high-spend SaaS keys.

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
    FROM `your-gcp-project.ai_telemetry.ai_api_logs`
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
ORDER BY token_surge_multiplier DESC;
