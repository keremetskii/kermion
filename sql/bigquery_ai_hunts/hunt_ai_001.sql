-- HUNT-AI-001: Distributed Model Extraction / Reasoning Distillation
-- MITRE ATLAS: AML.T0024 / AML.T0044 | Severity: CRITICAL
-- Dialect: Google BigQuery Standard SQL
-- Description: Detects coordinated Sybil account farms sharing a custom scraper TLS/SDK fingerprint across rotating ASNs to systematically harvest long reasoning traces (output/input >= 3.5x).
-- False-Positive Guard: Separates legitimate Enterprise CI/CD code-review bots (single ASN, input >> output, zero reasoning scrape) and heavy SaaS backends (single org/ASN, no multi-account fingerprint fan-out).

WITH fp_cluster AS (
    SELECT
        client_fingerprint,
        COUNT(DISTINCT account_id) AS cluster_accounts,
        COUNT(DISTINCT asn) AS cluster_asns,
        COUNT(DISTINCT prompt_template_hash) AS cluster_unique_prompts,
        AVG(CAST(output_tokens AS FLOAT64) / GREATEST(input_tokens, 1)) AS cluster_out_in_ratio,
        AVG(reasoning_tokens) AS cluster_avg_reasoning_tokens
    FROM `your-gcp-project.ai_telemetry.ai_api_logs`
    WHERE http_status = 200
    GROUP BY client_fingerprint
    HAVING COUNT(DISTINCT account_id) >= 5
       AND COUNT(DISTINCT asn) >= 2
       AND AVG(CAST(output_tokens AS FLOAT64) / GREATEST(input_tokens, 1)) >= 3.5
       AND AVG(reasoning_tokens) >= 400
),
account_stats AS (
    SELECT
        l.account_id,
        l.client_fingerprint,
        COUNT(*) AS request_count,
        COUNT(DISTINCT l.asn) AS distinct_asns,
        COUNT(DISTINCT l.src_ip) AS distinct_ips,
        ROUND(AVG(CAST(l.output_tokens AS FLOAT64) / GREATEST(l.input_tokens, 1)), 2) AS avg_out_in_ratio,
        ROUND(AVG(l.reasoning_tokens), 1) AS avg_reasoning_tokens,
        SUM(l.output_tokens + l.reasoning_tokens) AS total_harvested_tokens,
        MIN(l.event_ts) AS first_seen_utc,
        MAX(l.event_ts) AS last_seen_utc
    FROM `your-gcp-project.ai_telemetry.ai_api_logs` l
    INNER JOIN fp_cluster fc
        ON l.client_fingerprint = fc.client_fingerprint
    WHERE l.http_status = 200
    GROUP BY l.account_id, l.client_fingerprint
    HAVING COUNT(*) >= 30
       AND AVG(CAST(l.output_tokens AS FLOAT64) / GREATEST(l.input_tokens, 1)) >= 3.5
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
ORDER BY a.total_harvested_tokens DESC;
