# Databricks notebook source
# MAGIC %md
# MAGIC # ATDE Module 9: unpack the serverless runtime (run once)
# MAGIC Unpacks atde_m9_runtime.zip (lib, tools, conf with the three serverless fixes) into the volume, where every Module 9 notebook imports it from.

# COMMAND ----------

import os
import shutil
import zipfile
dst = "/Volumes/atde_lab/atde_m9/landing/repo"
if os.path.isdir(dst):
    shutil.rmtree(dst)
zipfile.ZipFile("/Volumes/atde_lab/atde_m9/landing/atde_m9_runtime.zip").extractall(dst)
print(sorted(os.listdir(dst)))
