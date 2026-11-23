-- ATDE-DET-0001 LOTL composite (Databricks SQL). Port of the production SPL (Module 1 package as carried forward to Module 7):
--   m8_sd_hits(1)  SD1 to SD4 with the Module 6 tuning
--   m8_ec01(1)     edge admin session from an unfamiliar ASN followed by a configuration change
--   m8_ep01(1)     first internal endpoint reached from the edge device after EC01
--   m8_ai01(1)     AI/LLM API usage above the peer-group baseline
--   m8_risk_events(1,0) and m8_rule  risk events and the Module 6 risk incident rule
-- Inputs: silver_* views, lk_* lookups, params, and the baseline views from lotl_baselines.sql (bl_*).
-- SPL to SQL: streamstats last(x) by k -> last(x, true) OVER (PARTITION BY k ORDER BY ...); streamstats current=f last() -> lag();
-- mvexpand -> explode; dedup k -> row_number() = 1; streamstats sum()/dc() -> running sum and size(collect_set()) over a window.

-- ---------------------------------------------------------------- SD1 to SD4 (m8_sd_hits)
CREATE OR REPLACE TEMP VIEW proc_det AS
SELECT pr.*, concat(' ', lower(pr.process), ' ') AS lc FROM silver_proc pr CROSS JOIN params p WHERE pr.t >= p.det_start AND pr.t < p.det_end;

CREATE OR REPLACE TEMP VIEW sd_raw AS
SELECT d.*,
  CASE WHEN process_name = 'wmic.exe' AND lc RLIKE r'/node:\s*"?([a-z0-9.\-]+)' AND lc RLIKE r'process\s+call\s+create'
       THEN regexp_extract(lc, r'/node:\s*"?([a-z0-9.\-]+)', 1) END AS wtg,
  process_name = 'sc.exe' AND lc RLIKE r'\\\\([a-z0-9.\-]+)\s+create\s+([a-z0-9_.\-]+)' AS is_sc,
  CASE WHEN process_name = 'wevtutil.exe' AND lc RLIKE r'\s(cl|clear-log)\s+"?([a-z0-9/\- ]+?)"?(\s|$)'
            THEN trim(regexp_extract(lc, r'\s(cl|clear-log)\s+"?([a-z0-9/\- ]+?)"?(\s|$)', 2))
       WHEN process_name IN ('powershell.exe', 'pwsh.exe') AND lc RLIKE r'clear-eventlog\s+(-logname\s+)?"?([a-z0-9]+)'
            THEN regexp_extract(lc, r'clear-eventlog\s+(-logname\s+)?"?([a-z0-9]+)', 2) END AS log,
  CASE WHEN lc RLIKE r'\s-(v|ve|ver|vers|versi|versio|version)\s+2(\.0)?\s' THEN 1 ELSE 0 END AS downgrade,
  regexp_extract(lc, r'\\\\([a-z0-9.\-]+)\s+create\s+([a-z0-9_.\-]+)', 1) AS sc_target,
  regexp_extract(lc, r'\\\\([a-z0-9.\-]+)\s+create\s+([a-z0-9_.\-]+)', 2) AS svc_name
FROM proc_det d;

CREATE OR REPLACE TEMP VIEW sd_scored AS
SELECT r.*, coalesce(ep.host_count, 0) AS parent_hosts, CASE WHEN ab.exec_count IS NOT NULL THEN 1 ELSE 0 END AS peer,
       coalesce(sv.host_count, 0) AS svc_hosts,
       CASE WHEN process_name IN ('powershell.exe', 'pwsh.exe')
                 AND lc RLIKE r'\s-(e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\s' THEN 'SD1'
            WHEN wtg IS NOT NULL THEN 'SD2' WHEN is_sc THEN 'SD3' WHEN log IS NOT NULL THEN 'SD4' END AS contributor
FROM sd_raw r
LEFT JOIN bl_encoded_parent ep ON ep.parent_process_name = r.parent_process_name
LEFT JOIN bl_admin ab ON ab.user = r.user AND ab.dest = r.dest AND ab.role = 'wmic_src'
LEFT JOIN bl_service sv ON sv.svc_name = r.svc_name;

CREATE OR REPLACE TEMP VIEW sd_hits AS
SELECT x.t, x.contributor, x.dest, x.user,
       CASE x.contributor WHEN 'SD1' THEN p.w_sd1_enc + x.downgrade * p.w_sd1_downgrade WHEN 'SD2' THEN CASE WHEN x.peer = 1 THEN p.w_sd2_peer ELSE p.w_sd2 END
                          WHEN 'SD3' THEN p.w_sd3 WHEN 'SD4' THEN CASE WHEN x.log IN ('security', 'system') THEN p.w_sd4_sec ELSE p.w_sd4_other END END AS risk_score,
       CASE x.contributor WHEN 'SD1' THEN concat('downgrade=', x.downgrade, '; parent_hosts=', x.parent_hosts) WHEN 'SD2' THEN concat('target=', x.wtg, '; peer=', x.peer)
                          WHEN 'SD3' THEN concat('target=', x.sc_target, '; svc_name=', x.svc_name, '; svc_hosts=', x.svc_hosts)
                          WHEN 'SD4' THEN concat('log=', x.log) END AS detail,
       CASE x.contributor WHEN 'SD1' THEN x.parent_process_name WHEN 'SD2' THEN x.wtg WHEN 'SD3' THEN x.svc_name WHEN 'SD4' THEN x.log END AS threat_object,
       x.parent_process_name, x.process,
       concat(x.contributor, ':', x.dest, ':', x.user, ':', date_format(timestamp_seconds(x.t), "yyyyMMdd'T'HHmmss'Z'")) AS hit_id
FROM sd_scored x CROSS JOIN params p
WHERE x.contributor IS NOT NULL
  AND ((x.contributor = 'SD1' AND x.parent_hosts < p.common_parent_hosts) OR (x.contributor = 'SD3' AND x.svc_hosts < p.common_service_hosts)
       OR x.contributor IN ('SD2', 'SD4'));

-- ---------------------------------------------------------------- EC01 (m8_ec01): login then configuration change within 600 s, unfamiliar ASN for the peer group
CREATE OR REPLACE TEMP VIEW ec_seq AS
SELECT e.*, last(CASE WHEN action = 'login' THEN t END, true) OVER w AS s_login, last(CASE WHEN action = 'login' THEN src_ip END, true) OVER w AS s_ip,
       last(CASE WHEN action = 'login' THEN src_ip_long END, true) OVER w AS s_ip_long
FROM silver_edge e CROSS JOIN params p
WHERE e.t >= p.det_start AND e.t < p.det_end AND e.action IN ('login', 'config')
WINDOW w AS (PARTITION BY device, user ORDER BY t, line_no ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW);

CREATE OR REPLACE TEMP VIEW ec01 AS
SELECT g.*, a.asn, a.asn_org, a.asn_type, coalesce(ad.peer_group, 'unlisted') AS peer_group,
       p.w_ec01 + CASE WHEN a.asn_type IN ('hosting', 'residential_proxy', 'commercial_vpn') THEN p.w_ec01_risky_asn ELSE 0 END AS risk_score,
       concat('EC01:', g.device, ':', g.user, ':', date_format(timestamp_seconds(g.s_login), "yyyyMMdd'T'HHmmss'Z'")) AS hit_id
FROM (SELECT device, vendor, user, s_login, s_ip AS src_ip, max(s_ip_long) AS src_ip_long, min(q.t) AS t, count(*) AS changes,
             array_join(array_sort(collect_set(detail)), '; ') AS commands
      FROM ec_seq q CROSS JOIN params p
      WHERE action = 'config' AND s_login IS NOT NULL AND q.t - s_login <= p.ec_window
      GROUP BY device, vendor, user, s_login, s_ip) g
CROSS JOIN params p
LEFT JOIN lk_ip_asn a ON g.src_ip_long BETWEEN a.ip_start AND a.ip_end
LEFT JOIN lk_edge_admins ad ON ad.user = g.user
LEFT ANTI JOIN bl_edge_admin b ON b.peer_group = coalesce(ad.peer_group, 'unlisted') AND b.asn = a.asn;

-- ---------------------------------------------------------------- EP01 (m8_ep01): earliest logon from the appliance's internal address within 3600 s after EC01
CREATE OR REPLACE TEMP VIEW ep_seq AS
SELECT *, last(ec_t, true) OVER w AS ect, last(ec_hit, true) OVER w AS ec01_hit
FROM (
  SELECT l.t, i.device, 1 AS ord, l.dest, l.account, l.logon_type, l.remote_ip, CAST(NULL AS BIGINT) AS ec_t, CAST(NULL AS STRING) AS ec_hit
  FROM silver_logon l CROSS JOIN params p JOIN lk_edge_inventory i ON i.internal_ip = l.remote_ip
  LEFT ANTI JOIN bl_edge_service s ON s.device = i.device AND s.dest = l.dest AND s.account = l.account
  WHERE l.t >= p.det_start AND l.t < p.det_end AND l.logon_action = 'LogonSuccess'
  UNION ALL
  SELECT t, device, 0 AS ord, NULL, NULL, NULL, NULL, t AS ec_t, hit_id AS ec_hit FROM ec01
)
WINDOW w AS (PARTITION BY device ORDER BY t, ord ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW);

CREATE OR REPLACE TEMP VIEW ep01 AS
SELECT t, device, ec01_hit, dest, account, logon_type, remote_ip, t - ect AS gap_s, p.w_ep01 AS risk_score,
       concat('EP01:', dest, ':', account, ':', date_format(timestamp_seconds(t), "yyyyMMdd'T'HHmmss'Z'")) AS hit_id
FROM (SELECT q.*, row_number() OVER (PARTITION BY ec01_hit ORDER BY device, t, ord) AS rn
      FROM ep_seq q CROSS JOIN params p WHERE ord = 1 AND ect IS NOT NULL AND t - ect >= 0 AND t - ect <= p.ep_window) z
CROSS JOIN params p WHERE rn = 1;

-- ---------------------------------------------------------------- AI01 (m8_ai01): hourly features against the peer-group threshold
CREATE OR REPLACE TEMP VIEW ai_req_det AS
SELECT r.*, CASE WHEN o.calls IS NULL THEN r.origin_host END AS new_host
FROM silver_ai_req r CROSS JOIN params p LEFT JOIN bl_ai_origin o ON o.principal = r.principal AND o.origin_host = r.origin_host
WHERE r.t >= p.det_start AND r.t < p.det_end;

CREATE OR REPLACE TEMP VIEW ai_hours_det AS
SELECT principal, hour, count(*) AS calls, sum(tokens) AS tokens, sum(pattern) AS pattern_hits, count(DISTINCT origin_host) AS hosts,
       array_sort(collect_set(origin_host)) AS origin_hosts, array_sort(collect_set(new_host)) AS new_hosts, min(t) AS first_t,
       sum(gap) AS gs, sum(gap * gap) AS gss, count(gap) AS gn
FROM (SELECT d.*, floor(t / 3600) * 3600 AS hour,
             t - lag(t) OVER (PARTITION BY principal, floor(t / 3600) ORDER BY t, request_id) AS gap FROM ai_req_det d)
GROUP BY principal, hour;

CREATE OR REPLACE TEMP VIEW ai_feat AS
SELECT h.*, coalesce(pr.principal_type, 'unlisted') AS principal_type, coalesce(pr.peer_group, 'unlisted') AS peer_group, pb.threshold,
       coalesce(ob.max_calls, 0) AS own_max, CASE WHEN hb.calls IS NULL THEN 1 ELSE 0 END AS offhours,
       CASE WHEN gn >= 2 AND gs > 0 THEN round(sqrt(greatest((gss - gs * gs / gn) / (gn - 1), 0)) / (gs / gn), 2) END AS cadence_cv
FROM ai_hours_det h
LEFT JOIN lk_ai_principals pr ON pr.principal = h.principal
LEFT JOIN bl_ai_peer pb ON pb.peer_group = coalesce(pr.peer_group, 'unlisted')
LEFT JOIN bl_ai_principal ob ON ob.principal = h.principal
LEFT JOIN bl_ai_hour hb ON hb.principal = h.principal AND hb.hour_of_day = CAST(date_format(timestamp_seconds(h.hour), 'H') AS INT);

CREATE OR REPLACE TEMP VIEW ai01 AS
SELECT f.*, first_t AS t, new_hosts AS risk_hosts,
       p.w_ai01 + CASE WHEN size(new_hosts) > 0 THEN p.w_ai01_origin ELSE 0 END + CASE WHEN pattern_hits >= p.ai_pattern_min THEN p.w_ai01_pattern ELSE 0 END
         + offhours * p.w_ai01_offhours AS risk_score,
       array_join(filter(array('volume', CASE WHEN size(new_hosts) > 0 THEN 'new_origin' END, CASE WHEN pattern_hits >= p.ai_pattern_min THEN 'command_prompts' END,
                               CASE WHEN offhours = 1 THEN 'off_hours' END), x -> x IS NOT NULL), ';') AS reasons,
       concat('AI01:', principal, ':', date_format(timestamp_seconds(hour), "yyyyMMdd'T'HHmmss'Z'")) AS hit_id
FROM ai_feat f CROSS JOIN params p
WHERE principal_type = 'service' AND threshold IS NOT NULL AND calls > threshold;

-- ---------------------------------------------------------------- risk events (m8_risk_events(1,0)): one row per risk object
CREATE OR REPLACE TEMP VIEW risk_events AS
SELECT t, ro.risk_object, ro.risk_object_type, risk_score, contributor, threat_object,
       CASE contributor WHEN 'SD1' THEN 'T1059.001;T1027.010' WHEN 'SD2' THEN 'T1047' WHEN 'SD3' THEN 'T1543.003;T1569.002' WHEN 'SD4' THEN 'T1685.005'
                        WHEN 'EC01' THEN 'T1133;T1078.001;T1059.008' WHEN 'EP01' THEN 'T1021.001;T1078.002' WHEN 'AI01' THEN 'T1078.004;T1496.004;T1588.007' END AS mitre_attack,
       hit_id
FROM (
  SELECT t, risk_score, contributor, threat_object, hit_id,
         filter(array(named_struct('risk_object', dest, 'risk_object_type', 'system'),
                      CASE WHEN user NOT IN ('system', 'network service', 'local service', '') THEN named_struct('risk_object', user, 'risk_object_type', 'user') END),
                x -> x IS NOT NULL) AS objs
  FROM sd_hits
  UNION ALL SELECT t, risk_score, 'EC01', src_ip, hit_id, array(named_struct('risk_object', device, 'risk_object_type', 'system'),
                                                                 named_struct('risk_object', user, 'risk_object_type', 'user')) FROM ec01
  UNION ALL SELECT t, risk_score, 'EP01', device, hit_id, array(named_struct('risk_object', dest, 'risk_object_type', 'system'),
                                                                 named_struct('risk_object', account, 'risk_object_type', 'user')) FROM ep01
  UNION ALL SELECT t, risk_score, 'AI01', reasons, hit_id,
                   concat(array(named_struct('risk_object', principal, 'risk_object_type', 'user')),
                          transform(risk_hosts, h -> named_struct('risk_object', h, 'risk_object_type', 'system'))) FROM ai01
) LATERAL VIEW explode(objs) e AS ro;

-- ---------------------------------------------------------------- risk incident rule (m8_rule, Module 6): >= 100 points from >= 2 distinct contributors
CREATE OR REPLACE TEMP VIEW notables AS
SELECT risk_object, risk_object_type, sum(risk_score) AS risk_score, size(collect_set(contributor)) AS contributor_count,
       array_join(array_sort(collect_set(contributor)), ';') AS contributors, count(*) AS risk_events, min(t) AS first_t,
       min(CASE WHEN cum >= p.risk_threshold AND dcount >= p.min_contributors THEN t END) AS crossed_t,
       CASE WHEN sum(risk_score) >= p.tier_critical THEN 'critical' ELSE 'high' END AS tier
FROM (SELECT r.*, sum(risk_score) OVER w AS cum, size(collect_set(contributor) OVER w) AS dcount FROM risk_events r
      WINDOW w AS (PARTITION BY risk_object, risk_object_type ORDER BY t, contributor ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)) z
CROSS JOIN params p
GROUP BY risk_object, risk_object_type, p.risk_threshold, p.min_contributors, p.tier_critical
HAVING sum(risk_score) >= max(p.risk_threshold) AND size(collect_set(contributor)) >= max(p.min_contributors);
