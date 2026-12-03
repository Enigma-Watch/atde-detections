# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9 (serverless): Task beacon (Part A)
# MAGIC Beacon features per host and destination over the 7-day window, three unsupervised methods on the same standardized features (Spark KMeans, Spark bisecting KMeans, scikit-learn IsolationForest scored through a pandas UDF), robust z-score flags, tuning (sanctioned list, rare destinations) and precision against the labelled subset.

# COMMAND ----------

# MAGIC %pip install -q scikit-learn

# COMMAND ----------

import json
import os
import sys
dbutils.widgets.text("catalog", "atde_lab")
dbutils.widgets.text("schema", "atde_m9")
dbutils.widgets.text("raw_path", "/Volumes/atde_lab/atde_m9/landing/raw")
dbutils.widgets.text("lookup_path", "/Volumes/atde_lab/atde_m9/landing/lookups")
dbutils.widgets.text("export_path", "/Volumes/atde_lab/atde_m9/landing/splunk_exports")
dbutils.widgets.text("run_id", "manual")
dbutils.widgets.text("mlflow_dir", "")
REPO_ROOT = "/Volumes/atde_lab/atde_m9/landing/repo"
if not os.path.isdir(os.path.join(REPO_ROOT, "lib")):
    raise Exception("Unpack atde_m9_runtime.zip into " + REPO_ROOT + " first (see 00_unpack_runtime_m9)")
for m in [k for k in sys.modules if k.startswith("atde_dbx") or k in ("run_m9", "run_pipeline")]:
    del sys.modules[m]
sys.path[:] = [p for p in sys.path if "atde-detections" not in p]
for sub in ("lib", "tools"):
    if os.path.join(REPO_ROOT, sub) not in sys.path:
        sys.path.insert(0, os.path.join(REPO_ROOT, sub))
spark.conf.set("spark.sql.session.timeZone", "UTC")
spark.conf.set("spark.sql.ansi.enabled", "false")
import run_m9  # noqa: E402
from atde_dbx import m9  # noqa: E402
from atde_dbx.io import Lake, IS_DATABRICKS  # noqa: E402
CATALOG, SCHEMA = dbutils.widgets.get("catalog"), dbutils.widgets.get("schema")
RAW, LOOKUPS, EXPORT = dbutils.widgets.get("raw_path"), dbutils.widgets.get("lookup_path"), dbutils.widgets.get("export_path")
RUN_ID = dbutils.widgets.get("run_id")
lake = Lake(spark, catalog=CATALOG, schema=SCHEMA)
CONF = m9.CONF


def task(name):
    """Run one Workflow task with the verified job code (tools/run_m9.py) on this notebook's Spark session."""
    argv = ["--raw", RAW, "--lookups", LOOKUPS, "--lake", "/tmp/atde_lake", "--out", EXPORT, "--run-id", RUN_ID, "--tasks", name,
            "--catalog", CATALOG, "--schema", SCHEMA]
    if dbutils.widgets.get("mlflow_dir"):
        argv += ["--mlflow", dbutils.widgets.get("mlflow_dir")]
    return run_m9.main(argv, spark=spark)


print("Databricks" if IS_DATABRICKS else "local", spark.version, CATALOG, SCHEMA, RUN_ID)

# COMMAND ----------

s = task("beacon")
display(spark.createDataFrame(s["beacon"]["eval"]))
display(lake.read("gold_beacon_scores").where("km_flag + bkm_flag + if_flag > 0").orderBy("host", "domain"))
