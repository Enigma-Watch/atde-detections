"""ATDE-DET-0001 LOTL composite on Databricks: registers the silver tables and lookups as views, runs sql/lotl_baselines.sql and
sql/lotl_composite.sql, and returns the outputs in the exact column layout of the Splunk searches (so the diff is cell for cell)."""
import json
import os
import re

from pyspark.sql import functions as F

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONF = json.load(open(os.path.join(REPO, "conf", "atde_m8.json")))
TS = "yyyy-MM-dd'T'HH:mm:ss'Z'"


def iso(c):
    return F.date_format(F.timestamp_seconds(c), TS)


def sql_statements(path):
    text = open(path, encoding="utf-8").read()
    text = "\n".join(l for l in text.splitlines() if not l.strip().startswith("--"))
    return [s.strip() for s in re.split(r";\s*\n", text) if s.strip()]


def run_sql(spark, name, transform=None):
    for stmt in sql_statements(os.path.join(REPO, "sql", name)):
        spark.sql(transform(name, stmt) if transform else stmt)


def register(spark, silver, lk, params=None):
    for k, df in silver.items():
        df.createOrReplaceTempView(k)
    for k, df in lk.items():
        df.createOrReplaceTempView("lk_" + k)
    p = dict(CONF["lotl"]["params"], **(params or {}))
    spark.sql("CREATE OR REPLACE TEMP VIEW params AS SELECT " + ", ".join(f"CAST({v} AS BIGINT) AS {k}" for k, v in p.items()))


def run(spark, silver, lk, params=None, transform=None):
    """transform(file_name, statement) -> statement lets the variance drill swap one SPL-equivalent construct for a naive one."""
    register(spark, silver, lk, params)
    run_sql(spark, "lotl_baselines.sql", transform)
    run_sql(spark, "lotl_composite.sql", transform)
    t = spark.table
    out = {}
    out["a01_sd_hits"] = t("sd_hits").orderBy("t", "contributor", "dest").select(
        "hit_id", iso("t").alias("time"), "contributor", "dest", "user", "risk_score", "detail", "parent_process_name", "process")
    out["a02_ec01"] = t("ec01").orderBy("s_login", "device", "user").select(
        "hit_id", "device", "vendor", "user", "peer_group", "src_ip", "asn", "asn_org", "asn_type", iso("s_login").alias("login_time"),
        iso("t").alias("first_change"), (F.col("t") - F.col("s_login")).alias("gap_s"), "changes", "commands", "risk_score")
    out["a03_ep01"] = t("ep01").orderBy("t", "dest").select(
        "hit_id", "device", "ec01_hit", "dest", "account", "logon_type", "remote_ip", iso("t").alias("logon_time"), "gap_s", "risk_score")
    out["a04_ai01"] = t("ai01").orderBy("principal", "hour").select(
        "hit_id", "principal", "peer_group", iso("hour").alias("hour"), "calls", "threshold", "pattern_hits",
        F.array_join("origin_hosts", ";").alias("origin_hosts"), F.array_join("new_hosts", ";").alias("new_hosts"),
        F.format_string("%.2f", "cadence_cv").alias("cadence_cv"), "reasons", "risk_score")
    out["a05_risk_events"] = t("risk_events").orderBy("t", "contributor", "risk_object", "risk_object_type").select(
        iso("t").alias("time"), "risk_object", "risk_object_type", "risk_score", "contributor", "threat_object", "mitre_attack", "hit_id")
    out["a06_notables"] = t("notables").orderBy(F.desc("risk_score"), "risk_object").select(
        "risk_object", "risk_object_type", "risk_score", "contributor_count", "contributors", "risk_events", iso("first_t").alias("first_seen"),
        iso("crossed_t").alias("crossed_at"), "tier")
    s = lambda df, *k: df.orderBy(*[F.col(c).cast("string") for c in k])
    out["m8_edge_admin_baseline"] = s(t("bl_edge_admin"), "peer_group", "asn").select("peer_group", "asn", "asn_org", "asn_type", "logins", "users", "first_seen", "last_seen")
    out["m8_edge_admin_ip_baseline"] = s(t("bl_edge_admin_ip"), "device", "user", "src_ip").select("device", "user", "src_ip", "logins", "first_seen", "last_seen")
    out["m8_edge_service_baseline"] = s(t("bl_edge_service"), "device", "dest", "account").select("device", "dest", "account", "logons", "first_seen", "last_seen")
    out["m8_ai_peer_baseline"] = s(t("bl_ai_peer"), "peer_group").select("peer_group", "active_hours", "avg_calls", "stdev_calls", "threshold")
    out["m8_ai_principal_baseline"] = s(t("bl_ai_principal"), "principal").select("principal", "active_hours", "max_calls")
    out["m8_ai_origin_baseline"] = s(t("bl_ai_origin"), "principal", "origin_host").select("principal", "origin_host", "calls", "first_seen", "last_seen")
    out["m8_ai_hour_baseline"] = t("bl_ai_hour").orderBy(F.col("principal").cast("string"), "hour_of_day").select("principal", "hour_of_day", "calls")
    out["m8_encoded_parent_baseline"] = s(t("bl_encoded_parent"), "parent_process_name").select("parent_process_name", "host_count", "exec_count", "first_seen", "last_seen")
    out["m8_admin_baseline"] = s(t("bl_admin"), "user", "dest", "role").select("user", "dest", "role", "exec_count", "first_seen", "last_seen")
    out["m8_service_baseline"] = s(t("bl_service"), "svc_name").select("svc_name", "host_count", "create_count", "first_seen", "last_seen")
    return out


def risk_events_m1only(spark):
    """The same rule over the four Module 1 observables only (m8_risk_events(1,1))."""
    return spark.sql("SELECT * FROM risk_events WHERE contributor IN ('SD1','SD2','SD3','SD4')")


def run_rule(spark, source_view):
    """The risk incident rule statement of lotl_composite.sql over another risk-event view (for example the Module 1 observables only)."""
    stmt = [s for s in sql_statements(os.path.join(REPO, "sql", "lotl_composite.sql")) if "TEMP VIEW notables" in s][0]
    stmt = stmt.replace("TEMP VIEW notables", "TEMP VIEW notables_" + source_view).replace("FROM risk_events r", f"FROM {source_view} r")
    spark.sql(stmt)
    return spark.table("notables_" + source_view)
