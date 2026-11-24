"""Module 9 CI: static checks on the notebooks, the Workflow, the detection packages and the parameter file, then a full regression run of the
job compared byte for byte with tests/golden/m9. Usage: python3 tests/run_ci_m9.py --raw <lake files> --lookups <dir> [--skip-run]
Exit code 0 only when every check passes; tests/ci_report_m9.json holds the evidence."""
import argparse
import ast
import csv
import filecmp
import json
import os
import re
import subprocess
import sys
import tempfile

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
R = []


def check(name, ok, detail=""):
    R.append(dict(check=name, ok=bool(ok), detail=detail))
    print(("PASS  " if ok else "FAIL  ") + name + (f"  [{detail}]" if detail else ""), flush=True)


def nb_code(path):
    text = open(path, encoding="utf-8").read()
    cells = text[len("# Databricks notebook source"):].split("# COMMAND ----------")
    return text.startswith("# Databricks notebook source"), "\n".join(c for c in cells if not all(
        ln.startswith("# MAGIC") for ln in c.strip().split("\n") if ln.strip()))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--lookups", required=True)
    ap.add_argument("--skip-run", action="store_true")
    a = ap.parse_args()
    conf = json.load(open(os.path.join(REPO, "conf/atde_m9.json")))
    check("conf/atde_m9.json parses and carries every section", all(k in conf for k in ("beacon", "dga", "peer", "triage", "sweep_rules", "sweep_rx", "publish")))
    nbs = sorted(f for f in os.listdir(os.path.join(REPO, "notebooks")) if f.startswith(("4", "_setup_m9")))
    for f in nbs:
        hdr, code = nb_code(os.path.join(REPO, "notebooks", f))
        try:
            ast.parse(code)
            ok = True
        except SyntaxError as e:
            ok = False
            code = str(e)
        check(f"notebook {f}: Databricks source format and valid Python", hdr and ok)
    job = json.load(open(os.path.join(REPO, "workflows/atde_m9_job.json")))
    keys = {t["task_key"] for t in job["tasks"]}
    paths_ok = all(os.path.exists(os.path.join(REPO, t["notebook_task"]["notebook_path"] + ".py")) for t in job["tasks"])
    deps_ok = all(d["task_key"] in keys for t in job["tasks"] for d in t.get("depends_on", []))
    check("Workflow atde_m9_job.json: 7 tasks, notebooks exist, dependencies resolve, schedule paused, UTC",
          len(job["tasks"]) == 7 and paths_ok and deps_ok and job["schedule"]["pause_status"] == "PAUSED" and job["schedule"]["timezone_id"] == "UTC")
    dets = sorted(d for d in os.listdir(os.path.join(REPO, "detections")) if d.startswith("ATDE-M9-"))
    det_ok = all(re.search(r"^id: " + re.escape(d) + "$", open(os.path.join(REPO, "detections", d, "detection.yml")).read(), re.M) for d in dets)
    gold_ok = all(os.path.exists(os.path.join(REPO, re.search(r"golden: ([^,}\s]+)", open(os.path.join(REPO, "detections", d, "detection.yml")).read()).group(1)))
                  for d in dets)
    check(f"detection packages {dets}: ids match folders, golden files exist", len(dets) == 5 and det_ok and gold_ok)
    bad = []
    for root, _, files in os.walk(REPO):
        if "/.git" in root:
            continue
        for f in files:
            if f.endswith((".py", ".json", ".yml", ".md", ".sql", ".csv")):
                t = open(os.path.join(root, f), encoding="utf-8", errors="ignore").read()
                if chr(0x2014) in t or chr(0x2013) in t:
                    bad.append(f)
    check("no em or en dashes in the repository text files", not bad, ",".join(bad[:5]))
    if not a.skip_run:
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            pr = subprocess.run([sys.executable, os.path.join(REPO, "tools/run_m9.py"), "--raw", a.raw, "--lookups", a.lookups, "--lake", os.path.join(tmp, "lake"),
                                 "--out", out, "--run-id", "ci"], capture_output=True, text=True)
            check("regression run of all seven tasks exits 0", pr.returncode == 0, pr.stderr[-300:] if pr.returncode else "")
            gd = os.path.join(REPO, "tests/golden/m9")
            cells, diff = 0, []
            for f in sorted(os.listdir(gd)):
                for r in csv.reader(open(os.path.join(gd, f))):
                    cells += len(r)
                if not os.path.exists(os.path.join(out, f)) or not filecmp.cmp(os.path.join(gd, f), os.path.join(out, f), shallow=False):
                    diff.append(f)
            check(f"every golden file reproduced byte for byte ({len(os.listdir(gd))} files, {cells} cells)", not diff, ",".join(diff))
    n = sum(r["ok"] for r in R)
    json.dump(dict(passed=n, total=len(R), checks=R), open(os.path.join(REPO, "tests/ci_report_m9.json"), "w"), indent=1)
    print(f"{n}/{len(R)} CI checks passed")
    sys.exit(0 if n == len(R) else 1)


if __name__ == "__main__":
    main()
