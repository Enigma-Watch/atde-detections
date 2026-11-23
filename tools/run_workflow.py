"""Execute workflows/atde_m8_detections_job.json locally: every notebook task, in dependency order, cell by cell, with a minimal dbutils
(widgets from the job parameters, secrets from ATDE_SECRET_<SCOPE>_<KEY> environment variables) and display() printing the DataFrame.

    python3 tools/run_workflow.py --param raw_path=... --param lookup_path=... --param export_path=... --lake <dir> --log <run_log.json>
"""
import argparse
import json
import os
import re
import sys
import time
import traceback

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


class Widgets:
    def __init__(self, values):
        self.v = dict(values)

    def text(self, name, default, label=None):
        self.v.setdefault(name, default)

    def get(self, name):
        return self.v[name]


class Secrets:
    def get(self, scope, key):
        return os.environ[f"ATDE_SECRET_{scope.upper()}_{key.upper()}"]


class DBUtils:
    def __init__(self, values):
        self.widgets, self.secrets = Widgets(values), Secrets()


def cells(path):
    src = open(path, encoding="utf-8").read()
    assert src.startswith("# Databricks notebook source"), path
    return [c.strip("\n") for c in src.split("# COMMAND ----------")]


def run_notebook(path, g):
    for c in cells(path):
        lines = c.splitlines()
        magic = [l for l in lines if l.startswith("# MAGIC")]
        if magic:
            m = re.match(r"# MAGIC %run (\S+)", magic[0])
            if m:
                run_notebook(os.path.join(os.path.dirname(path), m.group(1) + ".py"), g)
            continue
        exec(compile(c, path, "exec"), g)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--job", default=os.path.join(REPO, "workflows", "atde_m8_detections_job.json"))
    ap.add_argument("--param", action="append", default=[])
    ap.add_argument("--lake", required=True)
    ap.add_argument("--log", required=True)
    a = ap.parse_args()
    os.environ["ATDE_LAKE_ROOT"] = a.lake
    job = json.load(open(a.job))
    params = {p["name"]: p["default"] for p in job["parameters"]}
    params.update(dict(kv.split("=", 1) for kv in a.param))
    from run_pipeline import spark_session
    spark = spark_session()
    done, order, log = set(), [], dict(job=job["name"], spark=spark.version, tasks=[])
    tasks = {t["task_key"]: t for t in job["tasks"]}
    while len(order) < len(tasks):
        for k, t in tasks.items():
            if k not in done and all(d["task_key"] in done for d in t.get("depends_on", [])):
                order.append(k)
                done.add(k)
    os.chdir(os.path.join(REPO, "notebooks"))
    for k in order:
        t0 = time.time()
        g = dict(spark=spark, dbutils=DBUtils(params), display=lambda df: df.show(50, truncate=False), __name__="__main__")
        try:
            run_notebook(os.path.join(REPO, tasks[k]["notebook_task"]["notebook_path"] + ".py"), g)
            status = "SUCCESS"
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            status = "FAILED: " + str(e)[:300]
        log["tasks"].append(dict(task_key=k, status=status, seconds=round(time.time() - t0, 1)))
        print(json.dumps(log["tasks"][-1]), flush=True)
        json.dump(log, open(a.log, "w"), indent=1)
        if status != "SUCCESS":
            break
    log["result"] = "SUCCESS" if all(t["status"] == "SUCCESS" for t in log["tasks"]) and len(log["tasks"]) == len(tasks) else "FAILED"
    json.dump(log, open(a.log, "w"), indent=1)
    print(log["result"])


if __name__ == "__main__":
    main()
