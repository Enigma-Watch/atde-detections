# Databricks notebook source
# MAGIC %md
# MAGIC # Drills (not part of the scheduled Workflow)
# MAGIC Variance drill: the composite re-run with one Splunk-equivalence control removed at a time (V1 to V6), each diffed against the Splunk export.
# MAGIC Late-arriving data drill: the hourly schedule replayed over the ns-gw-01 relay backlog with lookback 0 h and 3 h, merged on risk_id.
# MAGIC Results are written to the output folder as variance_drill.csv and late_arrival_drill.json.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

import drills  # noqa: E402  (tools/drills.py; add REPO_ROOT/tools to sys.path)
sys.argv = ["drills", "--lake", lake.local_root, "--lookups", LOOKUPS, "--expected", EXPORTS, "--raw", RAW, "--out", os.path.join(EXPORTS, "..", "drills")]
drills.main()
