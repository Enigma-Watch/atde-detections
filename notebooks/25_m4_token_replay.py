# Databricks notebook source
# MAGIC %md
# MAGIC # Task m4_token_replay (Part B, v1.1)
# MAGIC ATDE-M4-TR: the Module 4 M4-SPL-04 transitions and v2 score in PySpark, plus the Module 8 v3 travel term, over the Module 4 detection
# MAGIC window and the Module 8 stress window. Prints the session alerts of both versions and the SPL generated for macro m8_tr_v3.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

from pyspark.sql import functions as F  # noqa: E402
from atde_dbx import m4  # noqa: E402
c = CONF["token_replay"]
lk = m4.lookups(spark, LOOKUPS)
files = [(os.path.join(RAW, "m4_entra_signin.ndjson"), "atde:m8:entra:signin"), (os.path.join(RAW, "m4_okta_system_log.ndjson"), "atde:m8:okta:system"),
         (os.path.join(RAW, "m8_stress_entra_signin.ndjson"), "atde:m8:entra:signin")]
lake.write(m4.land(spark, files), "bronze_m4")
lake.write(m4.silver(lake.read("bronze_m4"), lk), "silver_m4")
sv = lake.read("silver_m4")
tr = m4.transitions(sv, lk["user_network_baseline"], c["m4_det_start"], c["m4_det_end"]).unionByName(
    m4.transitions(sv, lk["user_network_baseline"], c["det_start"], c["det_end"]))
lake.write(tr.drop("raw"), "gold_tr_transitions")
sess = lake.read("gold_tr_transitions").groupBy("session_key").agg(F.first("user").alias("identity"), F.max("score").alias("max_v2"), F.max("score_v3").alias("max_v3"))
display(sess.where("max_v2 >= 50 OR max_v3 >= 50").orderBy("identity"))

# COMMAND ----------

print(m4.spl_eval_v3())
