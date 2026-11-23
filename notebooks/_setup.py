# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 8: shared setup
# MAGIC Run with `%run ./_setup` from every task notebook. Puts the repository `lib/` folder on the Python path (Databricks Repos, Files in Repos),
# MAGIC reads the job parameters and opens the lake. On Databricks the lake is Unity Catalog `<catalog>.<schema>`; elsewhere a local Delta root.

# COMMAND ----------

import json
import os
import sys

dbutils.widgets.text("catalog", "atde_lab")
dbutils.widgets.text("schema", "atde_m8")
dbutils.widgets.text("raw_path", "/Volumes/atde_lab/atde_m8/landing/raw")
dbutils.widgets.text("lookup_path", "/Volumes/atde_lab/atde_m8/landing/lookups")
dbutils.widgets.text("export_path", "/Volumes/atde_lab/atde_m8/landing/splunk_exports")
dbutils.widgets.text("run_id", "manual")
dbutils.widgets.text("lookback_hours", "3")
dbutils.widgets.text("hec_url", "")
dbutils.widgets.text("hec_index", "atde_m8_risk")
dbutils.widgets.text("hec_verify_tls", "true")

REPO_ROOT = os.path.abspath(os.path.join(os.getcwd(), ".."))
for sub in ("lib", "tools"):
    if os.path.isdir(os.path.join(REPO_ROOT, sub)) and os.path.join(REPO_ROOT, sub) not in sys.path:
        sys.path.insert(0, os.path.join(REPO_ROOT, sub))

from atde_dbx.io import Lake, IS_DATABRICKS  # noqa: E402
from atde_dbx import silver as S, lotl as L, token_replay as T, diff as D, publish as P  # noqa: E402

CONF = json.load(open(os.path.join(REPO_ROOT, "conf", "atde_m8.json")))
spark.conf.set("spark.sql.session.timeZone", "UTC")     # rule: UTC everywhere (variance drill V6)
lake = Lake(spark, catalog=dbutils.widgets.get("catalog"), schema=dbutils.widgets.get("schema"))
RAW, LOOKUPS, EXPORTS = dbutils.widgets.get("raw_path"), dbutils.widgets.get("lookup_path"), dbutils.widgets.get("export_path")
RUN_ID = dbutils.widgets.get("run_id")
print("Databricks runtime" if IS_DATABRICKS else "local Spark + delta-rs", spark.version, lake.catalog, lake.schema, RUN_ID)
