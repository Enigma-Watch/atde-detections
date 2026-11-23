-- ATDE-M1-CMP LOTL composite (Module 1 v1.1 package), Databricks SQL. Port of the Module 1 reference macros (renamed m8_m1_* in Module 8):
--   m8_m1_sd1  PowerShell v2 downgrade and encoded command          50 / 30 / 20
--   m8_m1_sd2  WMIC remote process creation against the peer baseline 40 unseen / 5 seen
--   m8_m1_sd3  service installed on a host with no service baseline   45, suspicious ImagePath 25
--   m8_m1_sd4  log clearing; +30 when another contributor >= 20 hit the same risk object 0 to 3600 s earlier the same UTC day
--   m8_m1_contributions, m8_m1_composite: max per detection, per risk object per UTC day; notable at >= 100 from >= 2 detections
-- Input: silver_m1 (one row per Windows event, t_ms = event time in milliseconds), m1_lk_* lookups (case-insensitive in Splunk: joins on
-- lower()), m1_params. Regexes are the Module 1 PCRE patterns; quote characters are written as \x27 and \x22 inside raw literals.

CREATE OR REPLACE TEMP VIEW m1_sd1_ev AS
SELECT s.*, coalesce(Image, NewProcessName, CASE WHEN EventID = 400 THEN 'powershell_engine' END) AS process_path,
       coalesce(CommandLine, HostApplication) AS cmd
FROM silver_m1 s CROSS JOIN m1_params p
WHERE s.t_ms >= p.detect_start * 1000 AND s.t_ms < p.detect_end * 1000
  AND ((sourcetype = p.st_sysmon AND EventID = 1) OR (sourcetype = p.st_winsec AND EventID = 4688) OR (sourcetype = p.st_powershell AND EventID = 400));

CREATE OR REPLACE TEMP VIEW m1_sd1 AS
SELECT g.*, 'ATDE-M1-SD1' AS detection_id, CAST(NULL AS STRING) AS target_dest,
       CASE WHEN downgrade = 1 AND encoded = 1 THEN 50 WHEN downgrade = 1 THEN 30 ELSE 20 END AS risk_score
FROM (
  SELECT floor(t_ms / 86400000) * 86400 AS day, dest, cmd, min(t_ms) AS t_ms, array_sort(collect_set(user))[0] AS user,
         array_join(array_sort(collect_set(parent)), '|') AS parent, array_join(array_sort(collect_set(sourcetype)), '|') AS evidence,
         max(downgrade) AS downgrade, max(encoded) AS encoded
  FROM (
    SELECT e.*, coalesce(ParentImage, ParentProcessName) AS parent,
           CASE WHEN cmd RLIKE r'(?i)(^|\s)[-/]v(e(r(s(i(o(n)?)?)?)?)?)?\s+[\x27\x22]?2(\.0)?([\x27\x22]|\s|$)' OR EngineVersion LIKE '2.%' THEN 1 ELSE 0 END AS downgrade,
           CASE WHEN cmd RLIKE r'(?i)(^|\s)[-/]e(c|n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?\s+[A-Za-z0-9+/=]{20,}' THEN 1 ELSE 0 END AS encoded
    FROM m1_sd1_ev e
    WHERE EventID = 400 OR process_path RLIKE r'(?i)\\powershell\.exe$' OR OriginalFileName = 'PowerShell.EXE'
  )
  WHERE (downgrade = 1 OR encoded = 1) AND dest IS NOT NULL AND cmd IS NOT NULL
  GROUP BY floor(t_ms / 86400000) * 86400, dest, cmd
) g
LEFT JOIN m1_lk_exceptions x ON lower(x.detection_id) = 'atde-m1-sd1' AND lower(x.host) = lower(g.dest) AND lower(x.user) = lower(g.user)
WHERE x.expires_epoch IS NULL OR g.t_ms / 1000.0 > CAST(x.expires_epoch AS DOUBLE);

-- SD2: WMIC remote process creation, peer_group x target_role against the 21-day baseline (whole window, then detection rows only)
CREATE OR REPLACE TEMP VIEW m1_sd2_ev AS
SELECT s.*, regexp_extract(CommandLine, r'(?i)/node:\s*\x22?([^\s\x22]+)', 1) AS target_raw
FROM silver_m1 s CROSS JOIN m1_params p
WHERE s.t_ms >= p.base_start * 1000 AND s.t_ms < p.detect_end * 1000
  AND ((sourcetype = p.st_sysmon AND EventID = 1) OR (sourcetype = p.st_winsec AND EventID = 4688))
  AND (coalesce(Image, NewProcessName) RLIKE r'(?i)\\wmic\.exe$' OR OriginalFileName = 'wmic.exe')
  AND CommandLine RLIKE r'(?i)/node:' AND CommandLine RLIKE r'(?i)process\s+call\s+create';

CREATE OR REPLACE TEMP VIEW m1_sd2_rows AS
SELECT period, day, dest, user, peer_group, target_dest, target_role, CommandLine, min(t_ms) AS t_ms,
       array_join(array_sort(collect_set(sourcetype)), '|') AS evidence
FROM (
  SELECT e.*, coalesce(pg.peer_group, 'unknown') AS peer_group, coalesce(hr.role, 'unknown') AS target_role,
         CASE WHEN e.t_ms < p.detect_start * 1000 THEN 'baseline' ELSE 'detect' END AS period, floor(e.t_ms / 86400000) * 86400 AS day
  FROM (SELECT e0.*, coalesce(hi.host, upper(regexp_replace(e0.target_raw, r'\..*$', ''))) AS target_dest
        FROM m1_sd2_ev e0 LEFT JOIN m1_lk_host_inventory hi ON lower(hi.ip) = lower(e0.target_raw)) e
  CROSS JOIN m1_params p
  LEFT JOIN m1_lk_host_inventory hr ON lower(hr.host) = lower(e.target_dest)
  LEFT JOIN m1_lk_peer_groups pg ON lower(pg.user) = lower(e.user)
)
WHERE dest IS NOT NULL AND user IS NOT NULL AND CommandLine IS NOT NULL
GROUP BY period, day, dest, user, peer_group, target_dest, target_role, CommandLine;

CREATE OR REPLACE TEMP VIEW m1_sd2 AS
SELECT r.*, 'ATDE-M1-SD2' AS detection_id, CASE WHEN peer_baseline_events > 0 THEN 5 ELSE 40 END AS risk_score,
       CASE WHEN peer_baseline_events > 0 THEN 'peer-normal' ELSE 'anomalous' END AS peer_status
FROM (SELECT x.*, sum(CASE WHEN period = 'baseline' THEN 1 ELSE 0 END) OVER (PARTITION BY peer_group, target_role) AS peer_baseline_events,
             size(collect_set(CASE WHEN period = 'baseline' THEN user END) OVER (PARTITION BY peer_group, target_role)) AS peer_baseline_users
      FROM m1_sd2_rows x) r
WHERE period = 'detect';

-- SD3: service creation on a host with no service-creation baseline, or a suspicious ImagePath
CREATE OR REPLACE TEMP VIEW m1_sd3_rows AS
SELECT period, day, dest, ServiceName, service_path, min(t_ms) AS t_ms, array_sort(collect_set(creator)) AS users,
       array_join(array_sort(collect_set(sourcetype)), '|') AS evidence
FROM (
  SELECT s.*, coalesce(ServiceFileName, ImagePath) AS service_path, CASE WHEN EventID = 4697 THEN user END AS creator,
         CASE WHEN s.t_ms < p.detect_start * 1000 THEN 'baseline' ELSE 'detect' END AS period, floor(s.t_ms / 86400000) * 86400 AS day
  FROM silver_m1 s CROSS JOIN m1_params p
  WHERE s.t_ms >= p.base_start * 1000 AND s.t_ms < p.detect_end * 1000
    AND ((sourcetype = p.st_winsec AND EventID = 4697) OR (sourcetype = p.st_winsys AND EventID = 7045))
)
WHERE dest IS NOT NULL AND ServiceName IS NOT NULL AND service_path IS NOT NULL
GROUP BY period, day, dest, ServiceName, service_path;

CREATE OR REPLACE TEMP VIEW m1_sd3 AS
SELECT t_ms, 'ATDE-M1-SD3' AS detection_id, dest, CAST(NULL AS STRING) AS target_dest, users[0] AS user, risk_score, ServiceName AS service_name, service_path,
       host_baseline_installs, suspicious_path, evidence, day
FROM (
  SELECT r.*, CASE WHEN host_baseline_installs = 0 THEN 45 WHEN suspicious_path = 1 THEN 25 ELSE 0 END AS risk_score
  FROM (SELECT x.*, sum(CASE WHEN period = 'baseline' THEN 1 ELSE 0 END) OVER (PARTITION BY dest) AS host_baseline_installs,
               CASE WHEN service_path RLIKE r'(?i)(cmd(\.exe)?\s+/c|powershell|\\temp\\|\\users\\public\\|\\appdata\\|\s-e(nc|c)?\s)' THEN 1 ELSE 0 END AS suspicious_path
        FROM m1_sd3_rows x) r
  WHERE period = 'detect'
)
WHERE risk_score > 0;

-- SD4: log clearing (one row per event)
CREATE OR REPLACE TEMP VIEW m1_sd4 AS
SELECT y.* FROM (
  SELECT s.t_ms, 'ATDE-M1-SD4' AS detection_id, s.dest,
         CASE WHEN s.CommandLine RLIKE r'(?i)/r:\s*\x22?([^\s\x22]+)' THEN upper(regexp_replace(regexp_extract(s.CommandLine, r'(?i)/r:\s*\x22?([^\s\x22]+)', 1), r'\..*$', '')) END AS target_dest,
         s.user, 30 AS risk_score,
         CASE WHEN EventID = 1102 THEN 'security_log_cleared_1102' WHEN EventID = 104 THEN 'log_cleared_104'
              WHEN EventID = 4104 AND ScriptBlockText RLIKE r'(?i)(clear-eventlog|remove-eventlog|limit-eventlog|\.ClearLog\(|wevtutil(\.exe)?\s+(cl|clear-log)\b)' THEN 'ps_scriptblock_clear'
              WHEN EventID IN (1, 4688) AND coalesce(Image, NewProcessName) RLIKE r'(?i)\\wevtutil\.exe$' AND CommandLine RLIKE r'(?i)\s(cl|clear-log)\s' THEN 'wevtutil_cl' END AS clear_method,
         coalesce(Channel, CASE WHEN EventID = 1102 THEN 'Security' END) AS cleared_channel, s.sourcetype AS evidence,
         floor(s.t_ms / 86400000) * 86400 AS day
  FROM silver_m1 s CROSS JOIN m1_params p
  WHERE s.t_ms >= p.detect_start * 1000 AND s.t_ms < p.detect_end * 1000
    AND ((sourcetype = p.st_winsec AND EventID IN (1102, 4688)) OR (sourcetype = p.st_winsys AND EventID = 104)
         OR (sourcetype = p.st_sysmon AND EventID = 1) OR (sourcetype = p.st_powershell AND EventID = 4104))
) y
LEFT JOIN m1_lk_exceptions x ON lower(x.detection_id) = 'atde-m1-sd4' AND lower(x.host) = lower(y.dest) AND lower(x.user) = lower(y.user)
WHERE y.clear_method IS NOT NULL AND (x.expires_epoch IS NULL OR y.t_ms / 1000.0 > CAST(x.expires_epoch AS DOUBLE));

-- Contributions: one row per risk object (source host, target host, user other than system), SD4 chain bonus
CREATE OR REPLACE TEMP VIEW m1_contrib_base AS
SELECT t_ms, detection_id, risk_score, ro.risk_object_type, ro.risk_object, floor(t_ms / 86400000) * 86400 AS day
FROM (
  SELECT t_ms, detection_id, risk_score, dest, target_dest, user FROM m1_sd1
  UNION ALL SELECT t_ms, detection_id, risk_score, dest, target_dest, user FROM m1_sd2
  UNION ALL SELECT t_ms, detection_id, risk_score, dest, target_dest, user FROM m1_sd3
  UNION ALL SELECT t_ms, detection_id, risk_score, dest, target_dest, user FROM m1_sd4
) c
LATERAL VIEW explode(filter(array(named_struct('risk_object_type', 'host', 'risk_object', dest),
                                  CASE WHEN target_dest IS NOT NULL THEN named_struct('risk_object_type', 'host', 'risk_object', target_dest) END,
                                  CASE WHEN user IS NOT NULL AND user <> 'system' THEN named_struct('risk_object_type', 'user', 'risk_object', user) END),
                            x -> x IS NOT NULL)) e AS ro;

CREATE OR REPLACE TEMP VIEW m1_contributions AS
SELECT c.t_ms, c.detection_id, c.risk_object_type, c.risk_object, c.day,
       c.risk_score + CASE WHEN c.detection_id = 'ATDE-M1-SD4' AND exists(c.other_times, o -> c.t_ms - o >= 0 AND c.t_ms - o <= 3600000) THEN 30 ELSE 0 END AS risk_score
FROM (SELECT b.*, collect_set(CASE WHEN detection_id <> 'ATDE-M1-SD4' AND risk_score >= 20 THEN t_ms END) OVER (PARTITION BY risk_object_type, risk_object, day) AS other_times
      FROM m1_contrib_base b) c;

CREATE OR REPLACE TEMP VIEW m1_composite_all AS
SELECT risk_object_type, risk_object, day, sum(sd_score) AS composite_score, count(DISTINCT detection_id) AS distinct_detections,
       array_join(array_sort(collect_set(detection_id)), '|') AS detections, array_join(array_sort(collect_set(concat(detection_id, '=', sd_score))), ';') AS breakdown,
       min(first_ms) AS first_ms, max(last_ms) AS last_ms,
       CASE WHEN sum(sd_score) >= 100 AND count(DISTINCT detection_id) >= 2 THEN 1 ELSE 0 END AS notable
FROM (SELECT risk_object_type, risk_object, day, detection_id, max(risk_score) AS sd_score, min(t_ms) AS first_ms, max(t_ms) AS last_ms
      FROM m1_contributions GROUP BY risk_object_type, risk_object, day, detection_id)
GROUP BY risk_object_type, risk_object, day;
