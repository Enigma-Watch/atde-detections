-- ATDE-DET-0001 LOTL composite: the ten baselines (Databricks SQL). Port of the m8_ref_03a..09c Splunk baseline searches (Module 7 03a..09c).
-- Inputs: silver_edge, silver_proc, silver_logon, silver_ai_req, lk_ip_asn, lk_edge_admins, lk_edge_inventory, lk_ai_principals, params.
-- On Databricks run after `USE CATALOG atde_lab; USE SCHEMA atde_m8;`. Scheduled weekly; the detection reads the resulting tables.
-- SPL to SQL: stats ... by -> GROUP BY; values() -> array_sort(collect_set()); dc() -> count(DISTINCT); lookup (CIDR) -> range join.

CREATE OR REPLACE TEMP VIEW edge_login_base AS
SELECT e.*, a.asn, a.asn_org, a.asn_type, coalesce(ad.peer_group, 'unlisted') AS peer_group
FROM silver_edge e CROSS JOIN params p
LEFT JOIN lk_ip_asn a ON e.src_ip_long BETWEEN a.ip_start AND a.ip_end
LEFT JOIN lk_edge_admins ad ON ad.user = e.user
WHERE e.t >= p.base_start AND e.t < p.base_end AND e.action = 'login';

-- 03a m8_edge_admin_baseline: ASNs seen per edge-admin peer group
CREATE OR REPLACE TEMP VIEW bl_edge_admin AS
SELECT peer_group, asn, array_join(array_sort(collect_set(asn_org)), ';') AS asn_org, array_join(array_sort(collect_set(asn_type)), ';') AS asn_type,
       count(*) AS logins, count(DISTINCT user) AS users, min(t) AS first_seen, max(t) AS last_seen
FROM edge_login_base WHERE asn IS NOT NULL GROUP BY peer_group, asn;

-- 03b m8_edge_admin_ip_baseline: source IPs per device and user (the naive variant)
CREATE OR REPLACE TEMP VIEW bl_edge_admin_ip AS
SELECT device, user, src_ip, count(*) AS logins, min(t) AS first_seen, max(t) AS last_seen
FROM edge_login_base GROUP BY device, user, src_ip;

-- 04a m8_edge_service_baseline: logons from an appliance's internal address
CREATE OR REPLACE TEMP VIEW bl_edge_service AS
SELECT i.device, l.dest, l.account, count(*) AS logons, min(l.t) AS first_seen, max(l.t) AS last_seen
FROM silver_logon l CROSS JOIN params p JOIN lk_edge_inventory i ON i.internal_ip = l.remote_ip
WHERE l.t >= p.base_start AND l.t < p.base_end AND l.logon_action = 'LogonSuccess'
GROUP BY i.device, l.dest, l.account;

-- AI hours in the baseline window (m8_ai_hours_base): calls per principal and hour
CREATE OR REPLACE TEMP VIEW ai_hours_base AS
SELECT h.principal, h.hour, count(*) AS calls, coalesce(pr.peer_group, 'unlisted') AS peer_group
FROM (SELECT r.principal, floor(r.t / 3600) * 3600 AS hour FROM silver_ai_req r CROSS JOIN params p WHERE r.t >= p.base_start AND r.t < p.base_end) h
LEFT JOIN lk_ai_principals pr ON pr.principal = h.principal
GROUP BY h.principal, h.hour, pr.peer_group;

-- 05a m8_ai_peer_baseline: threshold = ceiling(mean + 3 sigma) of hourly calls, mean and sigma from sums and sums of squares
CREATE OR REPLACE TEMP VIEW bl_ai_peer AS
SELECT peer_group, active_hours, format_string('%.2f', round(s / active_hours, 2)) AS avg_calls,
       format_string('%.2f', round(sd, 2)) AS stdev_calls, CAST(ceiling(s / active_hours + ai_sigma * sd) AS BIGINT) AS threshold
FROM (SELECT g.peer_group, count(*) AS active_hours, sum(calls) AS s, max(p.ai_sigma) AS ai_sigma,
             CASE WHEN count(*) > 1 THEN sqrt(greatest((sum(calls * calls) - sum(calls) * sum(calls) / count(*)) / (count(*) - 1), 0)) ELSE 0 END AS sd
      FROM ai_hours_base g CROSS JOIN params p GROUP BY g.peer_group);

-- 05b m8_ai_principal_baseline
CREATE OR REPLACE TEMP VIEW bl_ai_principal AS
SELECT principal, count(*) AS active_hours, max(calls) AS max_calls FROM ai_hours_base GROUP BY principal;

-- 05c m8_ai_origin_baseline
CREATE OR REPLACE TEMP VIEW bl_ai_origin AS
SELECT r.principal, r.origin_host, count(*) AS calls, min(r.t) AS first_seen, max(r.t) AS last_seen
FROM silver_ai_req r CROSS JOIN params p WHERE r.t >= p.base_start AND r.t < p.base_end GROUP BY r.principal, r.origin_host;

-- 05d m8_ai_hour_baseline: hours of day each principal was active
CREATE OR REPLACE TEMP VIEW bl_ai_hour AS
SELECT principal, CAST(date_format(timestamp_seconds(hour), 'H') AS INT) AS hour_of_day, sum(calls) AS calls
FROM ai_hours_base GROUP BY principal, CAST(date_format(timestamp_seconds(hour), 'H') AS INT);

CREATE OR REPLACE TEMP VIEW proc_base AS
SELECT pr.*, concat(' ', lower(pr.process), ' ') AS lc FROM silver_proc pr CROSS JOIN params p WHERE pr.t >= p.base_start AND pr.t < p.base_end;

-- 09a m8_encoded_parent_baseline: parents that launch encoded PowerShell, and on how many hosts
CREATE OR REPLACE TEMP VIEW bl_encoded_parent AS
SELECT parent_process_name, count(DISTINCT dest) AS host_count, count(*) AS exec_count, min(t) AS first_seen, max(t) AS last_seen
FROM proc_base
WHERE process_name IN ('powershell.exe', 'pwsh.exe')
  AND lc RLIKE r'\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s'
GROUP BY parent_process_name;

-- 09b m8_admin_baseline: users and source hosts that run WMIC remote process creation
CREATE OR REPLACE TEMP VIEW bl_admin AS
SELECT user, dest, 'wmic_src' AS role, count(*) AS exec_count, min(t) AS first_seen, max(t) AS last_seen
FROM proc_base
WHERE process_name = 'wmic.exe' AND lc RLIKE r'/node:\s*"?([a-z0-9.\-]+)' AND lc RLIKE r'process\s+call\s+create'
GROUP BY user, dest;

-- 09c m8_service_baseline: service names created remotely with sc.exe, and on how many targets
CREATE OR REPLACE TEMP VIEW bl_service AS
SELECT regexp_extract(lc, r'\\\\([a-z0-9.\-]+)\s+create\s+([a-z0-9_.\-]+)', 2) AS svc_name,
       count(DISTINCT regexp_extract(lc, r'\\\\([a-z0-9.\-]+)\s+create\s+([a-z0-9_.\-]+)', 1)) AS host_count, count(*) AS create_count,
       min(t) AS first_seen, max(t) AS last_seen
FROM proc_base
WHERE process_name = 'sc.exe' AND lc RLIKE r'\\\\([a-z0-9.\-]+)\s+create\s+([a-z0-9_.\-]+)'
GROUP BY regexp_extract(lc, r'\\\\([a-z0-9.\-]+)\s+create\s+([a-z0-9_.\-]+)', 2);
