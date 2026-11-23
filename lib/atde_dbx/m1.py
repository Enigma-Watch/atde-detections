"""ATDE-M1-CMP (Module 1 v1.1 LOTL composite) on Databricks: silver normalization of the Module 1 Windows telemetry (port of the props.conf
timestamps and the atde_m1_norm macro) and the composite in Databricks SQL (sql/m1_composite.sql). Outputs use the column layout of the
Module 8 Splunk searches A1 to A5 so the diff is cell for cell."""
import os

from pyspark.sql import functions as F

from .lotl import REPO, sql_statements

M1_FILES = {"atde_m1_sysmon.ndjson": "atde:m8:sysmon", "atde_m1_winsec.ndjson": "atde:m8:winsec", "atde_m1_powershell.ndjson": "atde:m8:powershell",
            "atde_m1_winsys.ndjson": "atde:m8:winsys"}
FIELDS = ["EventID", "Computer", "Image", "NewProcessName", "OriginalFileName", "CommandLine", "HostApplication", "EngineVersion", "ParentImage",
          "ParentProcessName", "User", "UserId", "SubjectUserName", "ServiceName", "ServiceFileName", "ImagePath", "ScriptBlockText", "Channel"]
PARAMS = dict(base_start=1790726400, detect_start=1792540800, detect_end=1793145600)
LOOKUPS = ["exceptions", "host_inventory", "peer_groups"]
TS = "yyyy-MM-dd'T'HH:mm:ss"


def land(spark, raw_root):
    """Bronze rows for the four Windows sources: raw line, source sourcetype, event time in ms (TimeCreated, %Y-%m-%dT%H:%M:%S.%3NZ)."""
    out = None
    for fn, st in M1_FILES.items():
        df = spark.read.text(os.path.join(raw_root, fn)).withColumnRenamed("value", "raw").withColumn("sourcetype", F.lit(st))
        out = df if out is None else out.unionByName(df)
    tc = F.get_json_object("raw", "$.TimeCreated")
    return out.withColumn("t_ms", F.expr("unix_millis(to_timestamp(translate(substr(get_json_object(raw, '$.TimeCreated'), 1, 23), 'T', ' ')))")) \
        .withColumn("TimeCreated", tc)


def silver(bronze):
    """Port of atde_m1_norm: dest = upper(host part of Computer); user = lower(text after the last backslash of User, UserId or
    SubjectUserName); machine accounts and service identities become 'system'; empty becomes null."""
    cols = [F.get_json_object("raw", f"$.{c}").alias(c) for c in FIELDS]
    s = bronze.select("t_ms", "sourcetype", *cols).withColumn("EventID", F.col("EventID").cast("int"))
    s = s.withColumn("dest", F.upper(F.regexp_replace("Computer", r"\..*$", "")))
    raw = F.lower(F.regexp_replace(F.coalesce(F.when(F.col("User") != "", F.col("User")), F.when(F.col("UserId") != "", F.col("UserId")),
                                              F.when(F.col("SubjectUserName") != "", F.col("SubjectUserName"))), r"^.*\\", ""))
    s = s.withColumn("user", F.when(raw.isNull() | (raw == ""), None)
                     .when(raw.endswith("$") | raw.isin("system", "local service", "network service"), "system").otherwise(raw))
    return s


def lookups(spark, root):
    return {k: spark.read.option("header", True).csv(os.path.join(root, f"atde_m1_{k}.csv")) for k in LOOKUPS}


def run(spark, silver_df, lk, transform=None):
    silver_df.createOrReplaceTempView("silver_m1")
    for k, df in lk.items():
        df.createOrReplaceTempView("m1_lk_" + k)
    p = dict({k: f"CAST({v} AS BIGINT)" for k, v in PARAMS.items()}, st_sysmon="'atde:m8:sysmon'", st_winsec="'atde:m8:winsec'", st_powershell="'atde:m8:powershell'", st_winsys="'atde:m8:winsys'")
    spark.sql("CREATE OR REPLACE TEMP VIEW m1_params AS SELECT " + ", ".join(f"{v} AS {k}" for k, v in p.items()))
    for stmt in sql_statements(os.path.join(REPO, "sql", "m1_composite.sql")):
        spark.sql(transform("m1_composite.sql", stmt) if transform else stmt)
    iso_ms = lambda c: F.concat(F.date_format(F.timestamp_millis(c), "yyyy-MM-dd'T'HH:mm:ss.SSS"), F.lit("Z"))  # noqa: E731
    iso_s = lambda c: F.date_format(F.timestamp_millis(c), TS)  # noqa: E731
    t = spark.table
    out = {
        "sd1": t("m1_sd1").orderBy("t_ms", "dest", "cmd").select(iso_ms("t_ms").alias("_time"), "detection_id", "dest", "target_dest", "user", "risk_score",
                                                              "downgrade", "encoded", "evidence", F.col("cmd")),
        "sd2": t("m1_sd2").orderBy("t_ms", "dest", "target_dest").select(iso_ms("t_ms").alias("_time"), "detection_id", "dest", "target_dest", "user", "risk_score",
                                                                       "peer_group", "target_role", "peer_baseline_events", "peer_baseline_users", "peer_status",
                                                                       "evidence", F.col("CommandLine").alias("cmd")),
        "sd3": t("m1_sd3").orderBy("t_ms", "dest").select(iso_ms("t_ms").alias("_time"), "detection_id", "dest", "target_dest", "user", "risk_score", "service_name",
                                                        "service_path", "host_baseline_installs", "suspicious_path", "evidence"),
        "sd4": t("m1_sd4").orderBy("t_ms", "dest").select(iso_ms("t_ms").alias("_time"), "detection_id", "dest", "target_dest", "user", "risk_score", "clear_method",
                                                        "cleared_channel", "evidence"),
        "composite_all": t("m1_composite_all").orderBy(F.desc("composite_score"), "risk_object_type", "risk_object").select(
            "risk_object_type", "risk_object", F.date_format(F.timestamp_seconds("day"), "yyyy-MM-dd").alias("day"), "composite_score", "distinct_detections",
            "detections", "breakdown", iso_s("first_ms").alias("first_seen"), iso_s("last_ms").alias("last_seen"), "notable"),
    }
    out["notables"] = out["composite_all"].where("notable = 1").drop("notable")
    out["contributions"] = t("m1_contributions").orderBy("t_ms", "detection_id", "risk_object_type", "risk_object").select(
        iso_ms("t_ms").alias("_time"), "t_ms", "detection_id", "risk_object_type", "risk_object", F.date_format(F.timestamp_seconds("day"), "yyyy-MM-dd").alias("day"),
        "risk_score")
    return out
