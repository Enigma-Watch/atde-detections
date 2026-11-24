# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: Task land (all parts)
# MAGIC Lands the 91-day lake: Squid proxy, Zeek DNS, Defender process and logon events, the labelled alert set and the Module 3 stage hits (bronze), then the silver tables with the internal host resolved from the asset inventory.

# COMMAND ----------

# MAGIC %run ./_setup_m9

# COMMAND ----------

s = task("land")
print(s["land"])
display(lake.read("silver_proxy").limit(20))
