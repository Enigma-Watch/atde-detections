# Databricks notebook source
# MAGIC %md
# MAGIC # Task m1_validation_diff (Part A, v1.1)
# MAGIC Multiset diff of the Databricks contributions and notables against the Splunk exports of saved searches A1 and A2 (CSV on the export
# MAGIC volume: a1_contributions.csv, a2_notables.csv). Key: detection, risk object, second and score (variance V7: compare to the second).
# MAGIC Fails the task when anything differs, so the Workflow cannot publish a divergent run.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

import collections, csv  # noqa: E401,E402
from pyspark.sql import functions as F  # noqa: E402
c = lake.read("gold_m1_contributions").select("detection_id", "risk_object_type", "risk_object", F.date_format(F.timestamp_millis("t_ms"), "yyyy-MM-dd'T'HH:mm:ss").alias("sec"),
                                             F.col("risk_score").cast("string").alias("risk_score")).collect()
dbx = collections.Counter(tuple(r) for r in c)
spl = collections.Counter((r["detection_id"], r["risk_object_type"], r["risk_object"], r["time"][:19], r["risk_score"])
                          for r in csv.DictReader(open(os.path.join(EXPORTS, "a1_contributions.csv"), encoding="utf-8")))
keys = set(dbx) | set(spl)
bad = [k for k in keys if dbx[k] != spl[k]]
n = lake.read("gold_m1_composite_all").where("notable = 1").select("risk_object_type", "risk_object", "composite_score").collect()
sn = {(r["risk_object_type"], r["risk_object"], r["composite_score"]) for r in csv.DictReader(open(os.path.join(EXPORTS, "a2_notables.csv"), encoding="utf-8"))}
nbad = {(r[0], r[1], str(r[2])) for r in n} ^ sn
rep = spark.createDataFrame([dict(result="contributions", keys=len(keys), differing=len(bad)), dict(result="notables", keys=len(sn), differing=len(nbad))])
lake.write(rep, "gold_validation_diff_v11")
display(rep)
if bad or nbad:
    raise Exception(f"validation diff failed: {len(bad)} contribution keys, {len(nbad)} notables differ")
