"""Module 8 v1.1 local job: Part A (ATDE-M1-CMP) and Part B (ATDE-M4-TR v2 and v3) on Delta tables, outputs in the Splunk layout, risk events
for the Splunk risk index. Usage: python3 tools/run_v11.py --raw <dir> --lookups <dir> --lake <dir> --out <dir> --run-id r2 [--variant name]"""
import argparse, json, os, sys, time  # noqa: E401
REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_pipeline import spark_session, write_csv  # noqa: E402

VARIANTS = {  # first-pass porting mistakes for the drill and challenge CH1 (statement transforms on sql/m1_composite.sql)
    "case_sensitive_lookups": lambda f, s: s.replace("lower(x.host) = lower(g.dest)", "x.host = g.dest").replace("lower(x.user) = lower(g.user)", "x.user = g.user")
    .replace("lower(hi.ip) = lower(e0.target_raw)", "hi.ip = e0.target_raw").replace("lower(hr.host) = lower(e.target_dest)", "hr.host = e.target_dest")
    .replace("lower(pg.user) = lower(e.user)", "pg.user = e.user").replace("lower(x.host) = lower(y.dest)", "x.host = y.dest").replace("lower(x.user) = lower(y.user)", "x.user = y.user"),
    "chain_window_exclusive": lambda f, s: s.replace("c.t_ms - o >= 0 AND c.t_ms - o <= 3600000", "c.t_ms - o > 0 AND c.t_ms - o < 3600000"),
    "sd4_no_null_guard": lambda f, s: s.replace("CASE WHEN s.CommandLine RLIKE r'(?i)/r:\\s*\\x22?([^\\s\\x22]+)' THEN upper(", "(upper(").replace(
        "'(?i)/r:\\s*\\x22?([^\\s\\x22]+)', 1), r'\\..*$', '')) END AS target_dest", "'(?i)/r:\\s*\\x22?([^\\s\\x22]+)', 1), r'\\..*$', ''))) AS target_dest"),
    "sum_not_max": lambda f, s: s.replace("max(risk_score) AS sd_score", "sum(risk_score) AS sd_score"),
    "no_day_bucket": lambda f, s: s.replace("PARTITION BY risk_object_type, risk_object, day)", "PARTITION BY risk_object_type, risk_object)")
    .replace("GROUP BY risk_object_type, risk_object, day, detection_id", "GROUP BY risk_object_type, risk_object, detection_id, day"),
}


def main():
    ap = argparse.ArgumentParser()
    for a in ("raw", "lookups", "lake", "out"):
        ap.add_argument("--" + a, required=True)
    ap.add_argument("--run-id", default="r2")
    ap.add_argument("--variant", default=None)
    ap.add_argument("--parts", default="a,b")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    from pyspark.sql import functions as F
    from atde_dbx import m1, m4, publish as P
    from atde_dbx.io import Lake
    spark = spark_session()
    lake = Lake(spark, local_root=a.lake)
    timing, counts = {}, {}
    risk = None
    if "a" in a.parts:
        t0 = time.time()
        lake.write(m1.land(spark, a.raw), "bronze_m1")
        sv = m1.silver(lake.read("bronze_m1"))
        lake.write(sv, "silver_m1")
        out = m1.run(spark, lake.read("silver_m1"), m1.lookups(spark, a.lookups), transform=VARIANTS.get(a.variant))
        for k, df in out.items():
            counts["a_" + k] = write_csv(df.drop("t_ms") if "t_ms" in df.columns else df, os.path.join(a.out, f"a_{k}.csv"))
        from pyspark.sql import Window
        c = spark.table("m1_contributions")
        # identical contributions can share detection, object and millisecond (one event seen as Sysmon and as Security 4688): number them so
        # risk_id stays unique and the outbox MERGE never collapses two rows (fault F-12)
        c = c.withColumn("seq", F.row_number().over(Window.partitionBy("detection_id", "risk_object_type", "risk_object", "t_ms").orderBy(F.desc("risk_score"))))
        lake.write(c, "gold_m1_contributions")
        risk = c.select((F.col("t_ms") / 1000.0).alias("t"), "risk_object", "risk_object_type", F.col("risk_score").cast("double").alias("risk_score"),
                        F.col("detection_id").alias("contributor"), F.lit("").alias("threat_object"), F.lit("").alias("mitre_attack"),
                        F.concat_ws(":", "detection_id", "risk_object_type", "risk_object", F.col("t_ms").cast("string"), F.col("seq").cast("string")).alias("hit_id"))
        risk = P.risk_rows(risk, "ATDE-M1-CMP", a.run_id)
        timing["part_a"] = round(time.time() - t0, 1)
    if "b" in a.parts and not a.variant:
        t0 = time.time()
        lk = m4.lookups(spark, a.lookups)
        files = [(os.path.join(a.raw, "m4_entra_signin.ndjson"), "atde:m8:entra:signin"), (os.path.join(a.raw, "m4_okta_system_log.ndjson"), "atde:m8:okta:system"),
                 (os.path.join(a.raw, "m8_stress_entra_signin.ndjson"), "atde:m8:entra:signin")]
        lake.write(m4.land(spark, files), "bronze_m4")
        lake.write(m4.silver(lake.read("bronze_m4"), lk), "silver_m4")
        sv = lake.read("silver_m4")
        conf = json.load(open(os.path.join(REPO, "conf", "atde_m8.json")))["token_replay"]
        tr = None
        for lo, hi in ((conf["m4_det_start"], conf["m4_det_end"]), (conf["det_start"], conf["det_end"])):
            x = m4.transitions(sv, lk["user_network_baseline"], lo, hi)
            tr = x if tr is None else tr.unionByName(x)
        lake.write(tr.drop("raw"), "gold_tr_transitions")
        tr = lake.read("gold_tr_transitions")
        counts["b_transitions"] = write_csv(m4.formatted(tr), os.path.join(a.out, "b_transitions.csv"))
        sess = tr.groupBy("session_key").agg(F.first("user").alias("identity"), F.max("score").alias("max_v2"), F.max("score_v3").alias("max_v3"),
                                             F.min("t_ms").alias("first_ms"))
        counts["b_sessions"] = write_csv(sess.orderBy("identity", "session_key"), os.path.join(a.out, "b_sessions.csv"))
        # TR03 risk events: the highest-scoring v3 transition of every session that alerts
        from pyspark.sql import Window
        w = Window.partitionBy("session_key").orderBy(F.desc("score_v3"), "t_ms")
        top = tr.withColumn("rn", F.row_number().over(w)).where("rn = 1 AND score_v3 >= 50")
        trr = top.select((F.col("t_ms") / 1000.0).alias("t"), F.col("user").alias("risk_object"), F.lit("user").alias("risk_object_type"),
                         F.col("score_v3").cast("double").alias("risk_score"), F.lit("TR03").alias("contributor"), F.col("src_ip").alias("threat_object"),
                         F.lit("T1550.004;T1539").alias("mitre_attack"), F.concat(F.lit("TR03:"), "session_key").alias("hit_id"))
        trr = P.risk_rows(trr, "ATDE-M4-TR", a.run_id)
        risk = trr if risk is None else risk.unionByName(trr)
        trf = m4.formatted(tr).withColumn("job_run_id", F.lit(a.run_id))
        rows = [r.asDict() for r in trf.collect()]
        with open(os.path.join(a.out, f"tr_transitions_{a.run_id}.ndjson"), "w") as f:
            for r in rows:
                f.write(json.dumps(r, separators=(",", ":")) + "\n")
        timing["part_b"] = round(time.time() - t0, 1)
    lines = P.to_ndjson(risk.orderBy("detection_id", "event_time", "risk_object_type", "risk_object").collect())
    with open(os.path.join(a.out, f"risk_events_{a.run_id}.ndjson"), "w") as f:
        f.write("\n".join(lines) + "\n")
    counts["risk_events"] = len(lines)
    if os.environ.get("ATDE_HEC_URL") and os.environ.get("ATDE_HEC_TOKEN"):
        counts["hec_acknowledged"] = P.post_hec(lines, os.environ["ATDE_HEC_URL"], os.environ["ATDE_HEC_TOKEN"], verify=os.environ.get("ATDE_HEC_VERIFY", "1") == "1",
                                                index=os.environ.get("ATDE_HEC_INDEX", P.INDEX))
    json.dump(dict(counts=counts, timing=timing, spark=spark.version), open(os.path.join(a.out, "run_summary.json"), "w"), indent=1)
    print(json.dumps(dict(counts=counts, timing=timing)))


if __name__ == "__main__":
    main()
