# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: Task publish (Part C)
# MAGIC Risk events for the Splunk risk index: triage alerts at or above the threshold, beacon pairs flagged by two or more tuned methods and lake-sweep campaigns; merged on risk_id into gold_risk_outbox and written as NDJSON (HEC posting as in Module 8: atde_dbx.publish.post_hec).

# COMMAND ----------

# MAGIC %run ./_setup_m9

# COMMAND ----------

s = task("publish")
print(s["publish"])
display(lake.read("gold_risk_outbox").orderBy("event_time"))
