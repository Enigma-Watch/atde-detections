# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: Task peer (Part A)
# MAGIC Command-family shares per Module 1 persona from Defender command lines, KMeans with k chosen by silhouette, agreement with atde_m1_peer_groups (adjusted Rand index) over the last 30 days and over 91 days.

# COMMAND ----------

# MAGIC %run ./_setup_m9

# COMMAND ----------

s = task("peer")
print({k: s["peer"][k] for k in ("k", "ari", "mismatches", "silhouette")})
print("91 days:", s["peer"]["contrast_91d"]["ari"], s["peer"]["contrast_91d"]["mismatches"])
display(lake.read("gold_peer_groups").orderBy("user"))
