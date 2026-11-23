# Databricks notebook source
# MAGIC %md
# MAGIC # Task publish_risk_index
# MAGIC Risk events of both detections to the Splunk risk index `atde_m8_risk` through the HTTP Event Collector, so the Splunk risk incident rule and the
# MAGIC analyst queue do not change. `risk_id = md5(detection_id|hit_id|risk_object_type|risk_object)`; the outbox Delta table is merged on
# MAGIC (risk_id, job_run_id), and the lookback re-emits recent hours so late events are caught without duplicates.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

from pyspark.sql import functions as F  # noqa: E402
ids = CONF["detection_ids"]
lre = lake.read("gold_lotl_risk_events")
tr = lake.read("gold_tr_transitions")
trr = tr.where("alert_v3 = 1").select("t", F.col("user").alias("risk_object"), F.lit("user").alias("risk_object_type"), F.col("score_v3").alias("risk_score"),
                                       F.lit("TR03").alias("contributor"), F.col("ip").alias("threat_object"), F.lit("T1550.004;T1539").alias("mitre_attack"),
                                       F.concat(F.lit("TR03:"), "tr_id").alias("hit_id"))
rows = P.risk_rows(lre, ids["lotl"], RUN_ID).unionByName(P.risk_rows(trr, ids["tr"], RUN_ID))
lake.merge(rows, "gold_risk_outbox", ["risk_id", "job_run_id"])
lines = P.to_ndjson(rows.orderBy("detection_id", "event_time", "contributor", "risk_object", "risk_object_type").collect())
hec_url = dbutils.widgets.get("hec_url")
if hec_url:
    token = dbutils.secrets.get(scope="atde", key="splunk_hec_token")
    print("HEC acknowledged", P.post_hec(lines, hec_url, token, index=dbutils.widgets.get("hec_index"),
                                             verify=dbutils.widgets.get("hec_verify_tls") == "true"))
else:
    print("hec_url not set: risk events written to gold_risk_outbox only", len(lines))
