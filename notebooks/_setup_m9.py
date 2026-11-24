# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: shared setup
# MAGIC Run with `%run ./_setup_m9` from every Module 9 task notebook. Puts the repository `lib/` and `tools/` folders on the Python path and reads the
# MAGIC job parameters. On Databricks the lake is Unity Catalog `<catalog>.<schema>` and the files are Unity Catalog Volumes; elsewhere a local Delta root.

# COMMAND ----------

import os
import sys

dbutils.widgets.text("catalog", "atde_lab")
dbutils.widgets.text("schema", "atde_m9")
dbutils.widgets.text("raw_path", "/Volumes/atde_lab/atde_m9/landing/raw")
dbutils.widgets.text("lookup_path", "/Volumes/atde_lab/atde_m9/landing/lookups")
dbutils.widgets.text("export_path", "/Volumes/atde_lab/atde_m9/landing/splunk_exports")
dbutils.widgets.text("run_id", "manual")
dbutils.widgets.text("mlflow_dir", "")

REPO_ROOT = os.path.abspath(os.path.join(os.getcwd(), ".."))
for sub in ("lib", "tools"):
    if os.path.isdir(os.path.join(REPO_ROOT, sub)) and os.path.join(REPO_ROOT, sub) not in sys.path:
        sys.path.insert(0, os.path.join(REPO_ROOT, sub))

import run_m9  # noqa: E402
from atde_dbx import m9  # noqa: E402
from atde_dbx.io import Lake  # noqa: E402
CATALOG, SCHEMA = dbutils.widgets.get("catalog"), dbutils.widgets.get("schema")
RAW, LOOKUPS, EXPORT = dbutils.widgets.get("raw_path"), dbutils.widgets.get("lookup_path"), dbutils.widgets.get("export_path")
RUN_ID = dbutils.widgets.get("run_id")
LAKE_ROOT = os.environ.get("ATDE_LAKE_ROOT", "/tmp/atde_lake")
lake = Lake(spark, catalog=CATALOG, schema=SCHEMA, local_root=LAKE_ROOT)
CONF = m9.CONF


def task(name):
    """Run one Workflow task with the verified job code (tools/run_m9.py) and return the run summary."""
    argv = ["--raw", RAW, "--lookups", LOOKUPS, "--lake", LAKE_ROOT, "--out", EXPORT, "--run-id", RUN_ID, "--tasks", name, "--catalog", CATALOG, "--schema", SCHEMA]
    if dbutils.widgets.get("mlflow_dir"):
        argv += ["--mlflow", dbutils.widgets.get("mlflow_dir")]
    return run_m9.main(argv)
