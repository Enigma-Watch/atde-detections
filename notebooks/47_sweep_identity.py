# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: Task sweep (Part C)
# MAGIC The Module 3 identity-chain re-run over 24 hours, 72 hours and the 91-day lake, and the eight-rule multi-source sweep over the lake and over the 7-day Splunk slice.

# COMMAND ----------

# MAGIC %run ./_setup_m9

# COMMAND ----------

s = task("sweep")
print(s["identity"], s["sweep_lake"], s["sweep_splunk"])
display(lake.read("gold_sweep_entities_lake").orderBy("total", ascending=False).limit(15))
