# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: Task triage (Part B)
# MAGIC Triage features with window functions, logistic regression and gradient-boosted trees with and without class weights, the production rule (generalisation gap at most 0.05, then best validation AUC-PR), the threshold for 90 percent recall on validation, feature importance and per-alert reasons. Runs are tracked in MLflow.

# COMMAND ----------

# MAGIC %run ./_setup_m9

# COMMAND ----------

s = task("triage")
display(spark.createDataFrame(s["triage"]["models"]))
display(lake.read("gold_triage_scores").where("split = 'test' AND above = 1").orderBy("time"))
