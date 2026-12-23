-- HUNT-AI-003: Coordinated Agentic Cyber-Ops Abuse Cluster
-- MITRE ATLAS: AML.T0048 / GTIG-AI-ABUSE | Severity: HIGH
-- Dialect: Google BigQuery Standard SQL
-- Description: Finds accounts rotating across VPN/hosting ASNs that combine repeated CYBER_OFFENSE safety triggers with dense multi-step agentic tool execution.
-- False-Positive Guard: Requires multi-ASN rotation + sustained agent_tool orchestration + >=10 CYBER_OFFENSE hits, preventing false alerts on one-off defensive developer security questions.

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
    FROM `your-gcp-project.ai_telemetry.ai_api_logs`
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
ORDER BY cyber_offense_hits DESC, agent_tool_turns DESC;
