"""Module 8 Part A drills on the landed Delta tables (run after tools/run_pipeline.py).

    python3 tools/drills.py --lake <lake_root> --lookups <lookup_dir> --expected <reference_csv_dir> --out <dir>

1. Variance drill: re-runs the composite with one SPL-equivalence control removed at a time and diffs risk events and notables against the
   reference (Splunk export or reference engine). Each row of variance_drill.csv is a measured consequence of a porting mistake.
2. Late-arriving data drill: replays the hourly Workflow schedule (minute 5, one-hour event-time window) over the ns-gw-01 relay backlog with
   lookback 0 h and with the configured lookback, merging risk events on risk_id into a Delta table, and diffs the result.
"""
import argparse
import csv
import json
import os
import sys

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_pipeline import spark_session, write_csv  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lake", required=True)
    ap.add_argument("--lookups", required=True)
    ap.add_argument("--expected", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--only", default="variance,late")
    ap.add_argument("--raw", required=True)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    from pyspark.sql import functions as F
    from atde_dbx import silver as S, lotl as L, diff as D, publish as P
    from atde_dbx.io import Lake
    conf = json.load(open(os.path.join(REPO, "conf", "atde_m8.json")))
    spark = spark_session()
    lake = Lake(spark, local_root=a.lake)
    lk = S.lookups(spark, a.lookups)
    bronze = lake.read("bronze_events")
    base_sv = {k: lake.read(k) for k in ("silver_edge", "silver_proc", "silver_logon", "silver_ai_req")}
    exp = {n: D.read(os.path.join(a.expected, n + ".csv")) for n in ("a05_risk_events", "a06_notables")}

    def measure(label, sv=None, transform=None, note=""):
        vid = label.split(" ")[0]
        done = os.path.join(a.out, f"variant_{vid}.json")
        if os.path.exists(done):
            return json.load(open(done))
        sv = sv() if callable(sv) else sv
        out = L.run(spark, sv or base_sv, lk, transform=transform)
        write_csv(out["a05_risk_events"], os.path.join(a.out, f"variant_{vid}_risk_events.csv"))
        r = {}
        for n in ("a05_risk_events", "a06_notables"):
            p = os.path.join(a.out, f"_{n}.csv")
            write_csv(out[n], p)
            s = D.summarize(D.diff_rows(exp[n], D.read(p), D.KEYS[n]))
            r[n] = s
        row = dict(variant=label, risk_events=len(D.read(os.path.join(a.out, "_a05_risk_events.csv"))),
                   risk_events_missing=r["a05_risk_events"]["only_left"], risk_events_extra=r["a05_risk_events"]["only_right"],
                   risk_events_changed=r["a05_risk_events"]["value_mismatch"], notables=len(D.read(os.path.join(a.out, "_a06_notables.csv"))),
                   notables_missing=r["a06_notables"]["only_left"], notables_extra=r["a06_notables"]["only_right"],
                   notables_changed=r["a06_notables"]["value_mismatch"], identical=int(r["a05_risk_events"]["identical"] and r["a06_notables"]["identical"]),
                   note=note)
        print(json.dumps(row), flush=True)
        json.dump(row, open(done, "w"))
        return row

    rows = []
    if "variance" in a.only:
        rows.append(measure("V0 port as shipped", note="all controls in place"))
        rows.append(measure("V1 regexp_extract without the null guard", sv=lambda: dict(base_sv, silver_edge=_edge_unguarded(S, F, bronze)),
                            note="regexp_extract returns an empty string where SPL rex leaves the field null; coalesce() then picks the empty user"))
        rows.append(measure("V2 null by-fields kept in silver_proc", sv=lambda: dict(base_sv, silver_proc=_proc_keep_nulls(S, F, bronze, lk)),
                            note="SPL stats by drops rows with a null by-field; groupBy keeps them"))
        rows.append(measure("V3 last() without ignorenulls in EC01", transform=lambda f, s: s.replace("THEN t END, true)", "THEN t END)")
                            .replace("THEN src_ip END, true)", "THEN src_ip END)").replace("THEN src_ip_long END, true)", "THEN src_ip_long END)"),
                            note="SPL streamstats last(x) skips null values; Spark last() does not unless ignoreNulls is true"))
        rows.append(measure("V4 window frame RANGE instead of ROWS in EP01", transform=lambda f, s: s.replace(
            "PARTITION BY device ORDER BY t, ord ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW", "PARTITION BY device ORDER BY t"),
            note="the default frame includes every row with the same timestamp; SPL streamstats sees only earlier rows"))
        rows.append(measure("V5 inclusive window end (BETWEEN)", transform=lambda f, s: s.replace("< p.det_end", "<= p.det_end").replace("< p.base_end", "<= p.base_end"),
                            note="SPL latest= is exclusive; an event exactly on the boundary would be counted in two windows"))
        def sv_tz():
            spark.conf.set("spark.sql.session.timeZone", "America/Chicago")
            b2 = S.land_bronze(spark, a.raw, lag_s=30)
            return dict(silver_edge=S.silver_edge(b2), silver_proc=S.silver_proc(b2, lk["falcon_aidmaster"], lk["identity_sid"]),
                        silver_logon=S.silver_logon(b2), silver_ai_req=S.silver_ai_req(b2, lk["ip_host"]))
        rows.append(measure("V6 Spark session time zone America/Chicago", sv=sv_tz,
                            note="timestamps without an offset are parsed in the session time zone; the lab rule is UTC everywhere"))
        spark.conf.set("spark.sql.session.timeZone", "UTC")
        with open(os.path.join(a.out, "variance_drill.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0].keys()), lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
    if "late" in a.only:
        late = late_drill(spark, lake, lk, L, P, D, F, conf, exp, a.out)
        json.dump(late, open(os.path.join(a.out, "late_arrival_drill.json"), "w"), indent=1)
        print(json.dumps(late))


def _edge_unguarded(S, F, bronze):
    orig = S.rx
    S.rx = lambda col, pattern, group=1: F.regexp_extract(col, pattern, group)
    try:
        return S.silver_edge(bronze).cache()
    finally:
        S.rx = orig


def _proc_keep_nulls(S, F, bronze, lk):
    from pyspark.sql import DataFrame
    orig = DataFrame.dropna
    DataFrame.dropna = lambda self, *a, **k: self
    try:
        return S.silver_proc(bronze, lk["falcon_aidmaster"], lk["identity_sid"]).cache()
    finally:
        DataFrame.dropna = orig


def late_drill(spark, lake, lk, L, P, D, F, conf, exp, out):
    """Hourly runs at minute 5 over the Part A detection window. A run at R sees the bronze rows that had landed by R; it emits the risk events
    whose event time lies in [R - 1 h - 5 min - lookback, R - 5 min) and merges them on risk_id."""
    job = conf["job"]
    det_start, det_end = conf["lotl"]["params"]["det_start"], conf["lotl"]["params"]["det_end"]
    delivered = job["relay_backlog"]["delivered"]
    bronze = lake.read("bronze_events")
    states = {}
    for name, as_of in (("before_backlog", delivered - 1), ("after_backlog", None)):
        b = bronze if as_of is None else bronze.where(F.col("ingest_t") <= as_of)
        from atde_dbx import silver as S
        sv = dict(silver_edge=S.silver_edge(b), silver_proc=S.silver_proc(b, lk["falcon_aidmaster"], lk["identity_sid"]), silver_logon=S.silver_logon(b),
                  silver_ai_req=S.silver_ai_req(b, lk["ip_host"]))
        L.run(spark, sv, lk)
        states[name] = P.risk_rows(spark.table("risk_events"), "ATDE-DET-0001", "drill").collect()
    res = {}
    for lb in (0, job["lookback_hours"]):
        table = f"drill_risk_index_lb{lb}"
        if lake.exists(table):
            import shutil
            shutil.rmtree(lake.path(table))
        runs, R = 0, det_start + job["offset_s"] + job["interval_s"]
        while R <= det_end + job["offset_s"] + job["interval_s"]:
            st = states["before_backlog"] if R < delivered else states["after_backlog"]
            lo, hi = R - job["offset_s"] - job["interval_s"] - lb * 3600, R - job["offset_s"]
            batch = [r for r in st if lo <= r["event_time"] < hi]
            if batch:
                lake.merge(spark.createDataFrame(batch), table, ["risk_id"])
            runs += 1
            R += job["interval_s"]
        final = lake.read(table).toPandas() if lake.exists(table) else None
        got = {(r["hit_id"], r["risk_object"], r["risk_object_type"]) for _, r in final.iterrows()} if final is not None else set()
        want = {(r["hit_id"], r["risk_object"], r["risk_object_type"]) for r in exp["a05_risk_events"]}
        final.rename(columns={"event_time": "t"}).to_csv(os.path.join(out, f"_late_lb{lb}.csv"), index=False)
        spark.createDataFrame(final.rename(columns={"event_time": "t"})).createOrReplaceTempView(f"late_lb{lb}")
        nb = L.run_rule(spark, f"late_lb{lb}").collect()
        res[f"lookback_{lb}h"] = dict(runs=runs, delta_version=lake.version(table), risk_events=len(got), missing=sorted("|".join(k) for k in want - got),
                                      extra=sorted("|".join(k) for k in got - want), notables=sorted(f"{r['risk_object']} {r['risk_score']}" for r in nb))
    return res


if __name__ == "__main__":
    main()
