# Databricks notebook source
# MAGIC %md
# MAGIC # Task m1_composite (Part A, v1.1)
# MAGIC ATDE-M1-CMP, the Module 1 v1.1 LOTL composite, in Databricks SQL (sql/m1_composite.sql) on Delta tables of the Module 1 Windows telemetry.
# MAGIC Writes bronze_m1, silver_m1, gold_m1_contributions and gold_m1_composite_all, and the Splunk-layout outputs used by the diff task.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

from atde_dbx import m1  # noqa: E402
lake.write(m1.land(spark, RAW), "bronze_m1")
lake.write(m1.silver(lake.read("bronze_m1")), "silver_m1")
out = m1.run(spark, lake.read("silver_m1"), m1.lookups(spark, LOOKUPS))
lake.write(spark.table("m1_contributions"), "gold_m1_contributions")
lake.write(spark.table("m1_composite_all"), "gold_m1_composite_all")
display(out["notables"])
