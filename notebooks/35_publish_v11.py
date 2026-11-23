# Databricks notebook source
# MAGIC %md
# MAGIC # Task publish_risk_index (v1.1)
# MAGIC ATDE-M1-CMP contributions and ATDE-M4-TR v3 session alerts (TR03) to the Splunk risk index through HEC. risk_id is deterministic and unique
# MAGIC (identical contributions in the same millisecond are numbered), the outbox is merged on (risk_id, job_run_id).

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

from pyspark.sql import Window, functions as F  # noqa: E402
c = lake.read("gold_m1_contributions")
c = c.withColumn("seq", F.row_number().over(Window.partitionBy("detection_id", "risk_object_type", "risk_object", "t_ms").orderBy(F.desc("risk_score"))))
a = P.risk_rows(c.select((F.col("t_ms") / 1000.0).alias("t"), "risk_object", "risk_object_type", F.col("risk_score").cast("double").alias("risk_score"),
                         F.col("detection_id").alias("contributor"), F.lit("").alias("threat_object"), F.lit("").alias("mitre_attack"),
                         F.concat_ws(":", "detection_id", "risk_object_type", "risk_object", F.col("t_ms").cast("string"), F.col("seq").cast("string")).alias("hit_id")),
                "ATDE-M1-CMP", RUN_ID)
tr = lake.read("gold_tr_transitions")
top = tr.withColumn("rn", F.row_number().over(Window.partitionBy("session_key").orderBy(F.desc("score_v3"), "t_ms"))).where("rn = 1 AND score_v3 >= 50")
b = P.risk_rows(top.select((F.col("t_ms") / 1000.0).alias("t"), F.col("user").alias("risk_object"), F.lit("user").alias("risk_object_type"),
                           F.col("score_v3").cast("double").alias("risk_score"), F.lit("TR03").alias("contributor"), F.col("src_ip").alias("threat_object"),
                           F.lit("T1550.004;T1539").alias("mitre_attack"), F.concat(F.lit("TR03:"), "session_key").alias("hit_id")), "ATDE-M4-TR", RUN_ID)
rows = a.unionByName(b)
lake.merge(rows, "gold_risk_outbox_v11", ["risk_id", "job_run_id"])
lines = P.to_ndjson(rows.orderBy("detection_id", "event_time", "risk_object_type", "risk_object").collect())
if dbutils.widgets.get("hec_url"):
    print("HEC acknowledged", P.post_hec(lines, dbutils.widgets.get("hec_url"), dbutils.secrets.get(scope="atde", key="splunk_hec_token"),
                                         index=dbutils.widgets.get("hec_index"), verify=dbutils.widgets.get("hec_verify_tls") == "true"))
else:
    print("hec_url not set: outbox only", len(lines))
