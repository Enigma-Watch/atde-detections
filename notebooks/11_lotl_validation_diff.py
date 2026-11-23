# Databricks notebook source
# MAGIC %md
# MAGIC # Task lotl_validation_diff (Part A)
# MAGIC Diffs every Databricks output against the Splunk export of the same search (CSV from the Splunk REST API, Search API v2, saved to the export
# MAGIC volume as `<name>.csv`). Writes `gold_validation_diff` and fails the task when any row differs, so the Workflow cannot publish a divergent run.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

import csv, io, os  # noqa: E401
# The validation contract: risk events, notables and the ten baselines (the Splunk lab exports these searches: A1, A2 and BL).
names = ["a05_risk_events", "a06_notables"] + [n for n in D.KEYS if n.startswith("m8_") and n.endswith("_baseline") and not n.startswith("m8_tr")]
report = []
for n in names:
    exp_path = os.path.join(EXPORTS, n + ".csv")
    if not os.path.exists(exp_path):
        report.append(dict(result=n, rows=0, match=0, value_mismatch=0, only_splunk=0, only_databricks=0, identical=False, note="no Splunk export"))
        continue
    pdf = lake.read("gold_" + n).toPandas().astype(str).replace({"None": "", "nan": ""})
    right = pdf.to_dict("records")
    rows = D.diff_rows(D.read(exp_path), right, D.KEYS[n])
    s = D.summarize(rows)
    report.append(dict(result=n, rows=s["rows"], match=s["match"], value_mismatch=s["value_mismatch"], only_splunk=s["only_left"],
                       only_databricks=s["only_right"], identical=s["identical"], note=""))
rep = spark.createDataFrame(report)
lake.write(rep, "gold_validation_diff")
display(rep)
bad = [r for r in report if not r["identical"]]
if bad:
    raise Exception(f"validation diff failed for {[r['result'] for r in bad]}")
