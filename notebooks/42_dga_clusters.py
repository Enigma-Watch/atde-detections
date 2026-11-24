# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: Task dga (Part A)
# MAGIC Name-shape features of every queried name and KMeans clusters; clusters whose names mostly fail to resolve are DGA.

# COMMAND ----------

# MAGIC %run ./_setup_m9

# COMMAND ----------

s = task("dga")
print(s["dga"])
display(lake.read("gold_dga_scores").groupBy("cluster").count().orderBy("cluster"))
