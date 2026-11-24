# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: Task beacon (Part A)
# MAGIC Beacon features per host and destination over the 7-day window, three unsupervised methods on the same standardized features (Spark KMeans, Spark bisecting KMeans, scikit-learn IsolationForest scored through a pandas UDF), robust z-score flags, tuning (sanctioned list, rare destinations) and precision against the labelled subset.

# COMMAND ----------

# MAGIC %run ./_setup_m9

# COMMAND ----------

s = task("beacon")
display(spark.createDataFrame(s["beacon"]["eval"]))
display(lake.read("gold_beacon_scores").where("km_flag + bkm_flag + if_flag > 0").orderBy("host", "domain"))
