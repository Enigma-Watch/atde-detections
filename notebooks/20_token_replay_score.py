# Databricks notebook source
# MAGIC %md
# MAGIC # Task token_replay_score (Part B)
# MAGIC ATDE-DET-0004: session transitions in Entra ID and Okta sign-ins, the Module 4 suppressions, the Module 4 v2 score and the Module 8 v3 score
# MAGIC (continuous in the ratio between the minimum feasible travel time and the observed time). Validates both against the labelled cases and prints
# MAGIC the generated SPL that carries v3 back into Splunk (macro `m8_tr_score`).

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

from pyspark.sql import functions as F  # noqa: E402
c = CONF["token_replay"]
lk = S.lookups(spark, LOOKUPS)
si = lake.read("silver_signin")
bl = T.user_asn_baseline(si, lk["geo_reference"], c["base_start"], c["base_end"])
lake.write(bl, "gold_tr_user_asn_baseline")
tr = T.transitions(si, lk["geo_reference"], lk["corp_egress"], bl, c["det_start"], c["det_end"])
lake.write(tr, "gold_tr_transitions")
display(T.formatted(tr))

# COMMAND ----------

# MAGIC %md Validation against the labelled cases (`truth/m8_tr_cases.csv` on the lookup volume) and a threshold sweep.

# COMMAND ----------

cases = spark.read.option("header", True).csv(os.path.join(LOOKUPS, "m8_tr_cases.csv"))
lab = tr.join(cases.select("user", "idp", "ip", "case", "label"), ["user", "idp", "ip"], "left").fillna({"case": "routine", "label": "benign"})
rows = []
for v in ("v2", "v3"):
    for thr in range(30, 85, 5):
        x = lab.where((F.col("suppressed_by") == "") & (F.col("score_" + v) >= thr))
        tp = x.where("label = 'attack'").count()
        rows.append(dict(version=v, threshold=thr, alerts=x.count(), true_positives=tp, false_positives=x.count() - tp))
display(spark.createDataFrame(rows).orderBy("version", "threshold"))

# COMMAND ----------

# MAGIC %md Generated SPL for production (copy into macro `m8_tr_score`; CI checks that the deployed macro equals this text).

# COMMAND ----------

print(T.spl_eval())
