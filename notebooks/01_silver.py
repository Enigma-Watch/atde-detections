# Databricks notebook source
# MAGIC %md
# MAGIC # Task silver
# MAGIC Field mapping from the Splunk normalization (props.conf EVAL- and LOOKUP- fields, `m8_edge_norm`, `m8_proc_det`, `m8_logon_norm`,
# MAGIC `m8_ai_req_*`, `m8_signins_*`) to silver Delta tables. See docs/field_mapping.md for the column-by-column map and the variance controls V1 to V6.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

bronze = lake.read("bronze_events")
lk = S.lookups(spark, LOOKUPS)
lake.write(S.silver_edge(bronze), "silver_edge")
lake.write(S.silver_proc(bronze, lk["falcon_aidmaster"], lk["identity_sid"]), "silver_proc")
lake.write(S.silver_logon(bronze), "silver_logon")
lake.write(S.silver_ai_req(bronze, lk["ip_host"]), "silver_ai_req")
lake.write(S.silver_signin(bronze), "silver_signin")
for t in ("silver_edge", "silver_proc", "silver_logon", "silver_ai_req", "silver_signin"):
    print(t, lake.read(t).count())
