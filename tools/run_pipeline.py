"""Run the ATDE Module 8 Databricks job locally with PySpark and Delta Lake (delta-rs): the same library calls the notebooks make, in the same
task order as workflows/atde_m8_detections_job.json.

    python3 tools/run_pipeline.py --raw <raw_dir> --lookups <lookup_dir> --lake <lake_root> --out <csv_dir> [--tasks land,silver,lotl,tr]

Writes every gold output as a Delta table under <lake_root>/atde_m8/ and as CSV under <csv_dir> (the layout of the Splunk exports, for the diff).
"""
import argparse
import csv
import json
import os
import sys
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "lib"))


def spark_session():
    from pyspark.sql import SparkSession
    return (SparkSession.builder.master("local[1]").appName("atde-m8").config("spark.driver.memory", "1g")
            .config("spark.sql.session.timeZone", "UTC").config("spark.ui.enabled", "false").config("spark.sql.shuffle.partitions", "4")
            .config("spark.sql.ansi.enabled", "false").getOrCreate())


def write_csv(df, path):
    rows = df.collect()
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(df.columns)
        for r in rows:
            w.writerow(["" if v is None else v for v in r])
    return len(rows)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", required=True)
    ap.add_argument("--lookups", required=True)
    ap.add_argument("--lake", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--tasks", default="land,silver,lotl,tr")
    ap.add_argument("--as-of", type=int, default=None, help="only bronze rows that had landed by this epoch (late-arrival drill)")
    ap.add_argument("--run-id", default="local")
    ap.add_argument("--lotl-risk-csv", default=None, help="publish these LOTL risk events instead of gold_lotl_risk_events (replay of an earlier job run)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    from atde_dbx import silver as S, lotl as L, token_replay as T
    from atde_dbx.io import Lake
    conf = json.load(open(os.path.join(REPO, "conf", "atde_m8.json")))
    spark = spark_session()
    lake = Lake(spark, local_root=a.lake)
    tasks = a.tasks.split(",")
    timing = {}
    t0 = time.time()
    if "land" in tasks:
        b = S.land_bronze(spark, a.raw, lag_s=conf["job"]["event_lag_s"], backlog=conf["job"]["relay_backlog"])
        lake.write(b, "bronze_events")
        timing["land"] = round(time.time() - t0, 1)
    bronze = lake.read("bronze_events")
    if a.as_of:
        bronze = bronze.where(bronze.ingest_t <= a.as_of)
    lk = S.lookups(spark, a.lookups)
    if "silver" in tasks:
        t1 = time.time()
        lake.write(S.silver_edge(bronze), "silver_edge")
        lake.write(S.silver_proc(bronze, lk["falcon_aidmaster"], lk["identity_sid"]), "silver_proc")
        lake.write(S.silver_logon(bronze), "silver_logon")
        lake.write(S.silver_ai_req(bronze, lk["ip_host"]), "silver_ai_req")
        lake.write(S.silver_signin(bronze), "silver_signin")
        timing["silver"] = round(time.time() - t1, 1)
    counts = {}
    if "lotl" in tasks:
        t1 = time.time()
        sv = {k: lake.read(k) for k in ("silver_edge", "silver_proc", "silver_logon", "silver_ai_req")}
        out = L.run(spark, sv, lk)
        for name, df in out.items():
            counts[name] = write_csv(df, os.path.join(a.out, name + ".csv"))
        lake.write(spark.table("risk_events"), "gold_lotl_risk_events")
        lake.write(spark.table("notables"), "gold_lotl_notables")
        L.risk_events_m1only(spark).createOrReplaceTempView("risk_events_m1")
        counts["a06b_notables_m1"] = write_csv(L.run_rule(spark, "risk_events_m1").select("risk_object"), os.path.join(a.out, "a06b_notables_m1.csv"))
        timing["lotl"] = round(time.time() - t1, 1)
    if "tr" in tasks:
        t1 = time.time()
        c = conf["token_replay"]
        si = lake.read("silver_signin")
        bl = T.user_asn_baseline(si, lk["geo_reference"], c["base_start"], c["base_end"])
        lake.write(bl, "gold_tr_user_asn_baseline")
        tr = T.transitions(si, lk["geo_reference"], lk["corp_egress"], bl, c["det_start"], c["det_end"])
        lake.write(tr, "gold_tr_transitions")
        counts["tr03_transitions"] = write_csv(T.formatted(tr), os.path.join(a.out, "tr03_transitions.csv"))
        counts["m8_tr_user_asn_baseline"] = write_csv(bl.orderBy("user", bl.asn.cast("string")), os.path.join(a.out, "m8_tr_user_asn_baseline.csv"))
        timing["tr"] = round(time.time() - t1, 1)
    if "publish" in tasks:
        t1 = time.time()
        from atde_dbx import publish as P
        from pyspark.sql import functions as F
        ids = conf["detection_ids"]
        if a.lotl_risk_csv:
            lre = spark.read.option("header", True).csv(a.lotl_risk_csv).withColumn("t", F.unix_timestamp("time", "yyyy-MM-dd'T'HH:mm:ss'Z'")) \
                .withColumn("risk_score", F.col("risk_score").cast("double"))
        else:
            lre = lake.read("gold_lotl_risk_events")
        tr = lake.read("gold_tr_transitions")
        trr = tr.where("alert_v3 = 1").select("t", F.col("user").alias("risk_object"), F.lit("user").alias("risk_object_type"), F.col("score_v3").alias("risk_score"),
                                               F.lit("TR03").alias("contributor"), F.col("ip").alias("threat_object"), F.lit("T1550.004;T1539").alias("mitre_attack"),
                                               F.concat(F.lit("TR03:"), "tr_id").alias("hit_id"))
        rows = P.risk_rows(lre, ids["lotl"], a.run_id).unionByName(P.risk_rows(trr, ids["tr"], a.run_id))
        rows = rows.orderBy("detection_id", "event_time", "contributor", "risk_object", "risk_object_type")
        lake.merge(rows, "gold_risk_outbox", ["risk_id", "job_run_id"])
        lines = P.to_ndjson(rows.collect())
        with open(os.path.join(a.out, f"risk_events_{a.run_id}.ndjson"), "w") as f:
            f.write("\n".join(lines) + "\n")
        counts["published_risk_events"] = len(lines)
        trf = T.formatted(tr).join(tr.select("tr_id", F.col("t").alias("event_time")), "tr_id").withColumn("job_run_id", F.lit(a.run_id))
        tl = [json.dumps(r.asDict(), separators=(",", ":")) for r in trf.orderBy("event_time", "tr_id").collect()]
        with open(os.path.join(a.out, f"tr_transitions_{a.run_id}.ndjson"), "w") as f:
            f.write("\n".join(tl) + "\n")
        counts["published_transitions"] = len(tl)
        if os.environ.get("ATDE_HEC_URL") and os.environ.get("ATDE_HEC_TOKEN"):
            counts["hec_acknowledged"] = P.post_hec(lines, os.environ["ATDE_HEC_URL"], os.environ["ATDE_HEC_TOKEN"], verify=os.environ.get("ATDE_HEC_VERIFY", "1") == "1",
                                                     index=os.environ.get("ATDE_HEC_INDEX", P.INDEX))
        counts["outbox_version"] = lake.version("gold_risk_outbox")
        timing["publish"] = round(time.time() - t1, 1)
    timing["total"] = round(time.time() - t0, 1)
    json.dump(dict(counts=counts, timing=timing, spark=spark.version), open(os.path.join(a.out, "run_summary.json"), "w"), indent=1)
    print(json.dumps(dict(counts=counts, timing=timing)))


if __name__ == "__main__":
    main()
