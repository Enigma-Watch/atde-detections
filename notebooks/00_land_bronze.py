# Databricks notebook source
# MAGIC %md
# MAGIC # Task land_bronze
# MAGIC One row per raw line in `bronze_events`: source, line number, event time (the props.conf TIME_PREFIX and TIME_FORMAT of each sourcetype, as a
# MAGIC Spark expression) and the time the line reached the landing zone. Production alternative: Auto Loader (`cloudFiles`) on the same volume.

# COMMAND ----------

# MAGIC %run ./_setup

# COMMAND ----------

bronze = S.land_bronze(spark, RAW, lag_s=CONF["job"]["event_lag_s"], backlog=CONF["job"]["relay_backlog"])
lake.write(bronze, "bronze_events")
display(lake.read("bronze_events").groupBy("source").count().orderBy("source"))
