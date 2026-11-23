# Field mapping and variance controls: Splunk to Databricks

Every row maps one Splunk construct used by ATDE-DET-0001 or ATDE-DET-0004 to its Databricks equivalent in this repository. The right-hand column
is what the code does; the variance controls are measured in notebooks/12 and tools/drills.py on the lab data.

## Module 1 composite (ATDE-M1-CMP, Module 8 v1.1 Part A)

| Splunk (Module 1) | Databricks | Where |
|---|---|---|
| `TIMESTAMP_FIELDS = TimeCreated`, `%3N` | `unix_millis(to_timestamp(...))`: whole milliseconds | lib/atde_dbx/m1.py land() |
| `atde_m1_norm` | `m1.silver()`: upper host, lower user after the last backslash, machine and service accounts to `system` | lib/atde_dbx/m1.py |
| lookups with `case_sensitive_match = false` | joins on `lower()` (V8) | sql/m1_composite.sql |
| `eventstats values(other_t) by object day` + `mvmap(...)` | `collect_set() OVER (PARTITION BY ...)` + `exists()` | m1_contributions |
| `mvappend(...)` + `mvexpand` | `explode(filter(array(named_struct(...)), x -> x IS NOT NULL))` | m1_contrib_base |
| default `_time` column (float truncated: `.736`) | exact milliseconds (`.737`) | V7: compare to the second |

## Parsing (props.conf to bronze and silver)

| Splunk | Databricks | Where |
|---|---|---|
| `TIME_PREFIX` / `TIME_FORMAT` per sourcetype, `TZ = UTC` | one Spark SQL expression per source in `EVENT_TIME`, session time zone UTC | lib/atde_dbx/silver.py |
| `eval _time=floor(_time)` | `unix_timestamp(...)` returns whole seconds | silver.py |
| `INDEXED_EXTRACTIONS = json`, `spath` | `get_json_object(raw, '$.path')`, `from_json` for arrays | silver.py |
| `EVAL-dest = lower(mvindex(split('properties.DeviceName', "."), 0))` | `lower(split(DeviceName, '\.')[0])` | silver_proc |
| `LOOKUP-m8_dest = m8_falcon_aidmaster aid OUTPUT dest` | left join on aid | silver_proc |
| `rex` (field null when no match) | `rx()`: `when(rlike(p), regexp_extract(...))` | silver_edge |
| `lookup ... match_type = CIDR(cidr)` | integer range join on `ip_start`, `ip_end` | silver.cidr_table |
| Okta `eventType` (indexed as `extracted_eventType`, read with `spath`) | `get_json_object(raw, '$.eventType')` | silver_signin |

## Search language (SPL to Databricks SQL and PySpark)

| SPL | Databricks | Note |
|---|---|---|
| `stats count by a b c` | `GROUP BY a, b, c` plus `dropna(subset=[a, b, c])` | SPL drops null groups (V2) |
| `values(x)` | `array_sort(collect_set(x))` | sorted and de-duplicated in both |
| `dc(x)` | `count(DISTINCT x)` | never `approx_count_distinct` in a validated port |
| `streamstats last(x) by k` | `last(x, true) OVER (PARTITION BY k ORDER BY t, line_no ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)` | ignore nulls (V3), row frame (V4) |
| `streamstats current=f last(x) by k` | `lag(x) OVER (PARTITION BY k ORDER BY t, id)` | add a deterministic tiebreaker |
| `dedup k` (after `sort`) | `row_number() OVER (PARTITION BY k ORDER BY ...) = 1` | |
| `mvexpand` | `LATERAL VIEW explode(...)` | |
| `earliest=A latest=B` | `t >= A AND t < B` | latest is exclusive (V5) |
| `round(x, 1)` | `round(x, 1)` (half up on the binary value) | identical on the lab data |
| `log(x, 10)`, `asin`, `sqrt`, `pi()` | `log10`, `asin`, `sqrt`, `pi()` | haversine identical to 0.1 km |
| `outputlookup` baseline | Delta table written by the weekly baseline task | |
| summary index / risk index | `gold_risk_outbox` merged on `risk_id`, posted to HEC | |

## Measured variance controls, Module 7 composite (extension, lab data, against the Splunk output)

| Control removed | Risk events (of 26) | Notables (of 3) |
|---|---|---|
| V1 regexp_extract without the null guard | 4 missing | unchanged |
| V2 null by-fields kept | no change on this data | unchanged |
| V3 last() without ignoreNulls | 10 missing | 2 missing |
| V4 RANGE frame instead of ROWS | no change on this data | unchanged |
| V5 inclusive window end | no change on this data | unchanged |
| V6 session time zone America/Chicago | 6 missing, 3 extra | 1 missing |

"No change on this data" means the lab data has no ties, boundary events or null keys that reach a contributor; the control stays in the code
because production data will.
