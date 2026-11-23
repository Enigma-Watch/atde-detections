# Databricks notebook source
# MAGIC %md
# MAGIC # Task lotl_composite (Part A)
# MAGIC ATDE-DET-0001: the Module 1 LOTL composite as carried forward to Module 7, in Databricks SQL (`sql/lotl_baselines.sql`, `sql/lotl_composite.sql`).
# MAGIC Writes the baselines, contributor hits, risk events and notables as Delta tables, and the Splunk-layout CSVs used by the validation diff.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

lk = S.lookups(spark, LOOKUPS)
silver = {k: lake.read(k) for k in ("silver_edge", "silver_proc", "silver_logon", "silver_ai_req")}
out = L.run(spark, silver, lk)
for name, df in out.items():
    lake.write(df, "gold_" + name)
lake.write(spark.table("risk_events"), "gold_lotl_risk_events")
lake.write(spark.table("notables"), "gold_lotl_notables")
display(out["a06_notables"])

# COMMAND ----------

# MAGIC %md The same rule over the four Module 1 observables only (Splunk `m8_risk_events(1,1)`): expected empty.

# COMMAND ----------

L.risk_events_m1only(spark).createOrReplaceTempView("risk_events_m1")
display(L.run_rule(spark, "risk_events_m1"))
