"""Module 9 local job: the seven Workflow tasks (land, beacon, dga, peer, triage, sweep, publish) on Delta tables, with outputs in the Splunk layout.
Usage: python3 tools/run_m9.py --raw <lake files> --lookups <dir> --lake <delta root> --out <dir> --run-id r1 [--tasks land,beacon,...] [--mlflow <dir>]"""
import argparse
import json
import os
import sys
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from run_pipeline import write_csv  # noqa: E402


def spark_session():
    if os.environ.get("DATABRICKS_RUNTIME_VERSION"):   # Databricks (serverless or classic): use the notebook session, do not build a local one
        from pyspark.sql import SparkSession
        return SparkSession.getActiveSession() or SparkSession.builder.getOrCreate()
    """Local session for the 91-day lake: 2 GB driver (the Module 8 helper uses 1 GB; the proxy table does not fit, fault F-01), UTC, 4 partitions."""
    from pyspark.sql import SparkSession
    return (SparkSession.builder.master("local[2]").appName("atde-m9").config("spark.driver.memory", os.environ.get("ATDE_SPARK_MEM", "2g"))
            .config("spark.sql.session.timeZone", "UTC").config("spark.ui.enabled", "false").config("spark.sql.shuffle.partitions", "4")
            .config("spark.sql.ansi.enabled", "false").config("spark.sql.execution.arrow.maxRecordsPerBatch", "20000").getOrCreate())

TASKS = ["land", "beacon", "dga", "peer", "triage", "sweep", "publish"]


def jdump(obj, path):
    with open(path, "w") as f:
        json.dump(obj, f, indent=1, sort_keys=True, default=str)
        f.write("\n")


def main(argv=None, spark=None):
    """argv: the command-line list; notebooks pass it explicitly (Databricks: Unity Catalog <catalog>.<schema>, Volumes paths)."""
    ap = argparse.ArgumentParser()
    for a in ("raw", "lookups", "lake", "out"):
        ap.add_argument("--" + a, required=True)
    ap.add_argument("--run-id", default="r1")
    ap.add_argument("--tasks", default=",".join(TASKS))
    ap.add_argument("--mlflow", default=None)
    ap.add_argument("--catalog", default="atde_lab")
    ap.add_argument("--schema", default="atde_m9")
    a = ap.parse_args(argv)
    os.makedirs(a.out, exist_ok=True)
    from pyspark.sql import functions as F
    from atde_dbx import m9, publish as P
    from atde_dbx.io import Lake
    if spark is None:
        spark = spark_session()
        try:
            spark.sparkContext.setLogLevel("ERROR")
        except Exception:   # Spark Connect and serverless have no SparkContext
            pass
    lake = Lake(spark, catalog=a.catalog, schema=a.schema, local_root=a.lake)
    C = m9.CONF
    tasks = a.tasks.split(",")
    log, summary = [], {}
    T0 = time.time()

    def done(task, t0, **kw):
        log.append(dict(task=task, seconds=round(time.time() - t0, 1), **kw))
        print(f"[{task}] {round(time.time() - t0, 1)} s {kw}", flush=True)

    # ------------------------------------------------------------ land: bronze and silver Delta tables
    if "land" in tasks:
        t0 = time.time()
        b = m9.land(spark, a.raw, a.lookups)
        for k, df in b.items():
            lake.write(df, k)
        sv = m9.silver({k: lake.read(k) for k in b})
        cnt = {}
        for k, df in sv.items():
            lake.write(df, k)
            cnt[k] = lake.read(k).count()
        done("land", t0, **cnt)
        summary["land"] = cnt
    rd = lake.read
    # ------------------------------------------------------------ Part A: beacons (7-day window = the Splunk retention slice)
    if "beacon" in tasks:
        t0 = time.time()
        feats = m9.beacon_features(rd("silver_proxy"), C["beacon"]["window_start"], C["beacon"]["window_end"])
        lake.write(feats, "gold_beacon_features")
        scored, msum = m9.outlier_scores(spark, rd("gold_beacon_features"))
        s, ev = m9.beacon_eval(scored, rd("lk_m9_sanctioned_domains"), rd("lk_m9_beacon_labels"))
        s = s.orderBy("host", "domain")
        lake.write(s, "gold_beacon_scores")
        n = write_csv(rd("gold_beacon_features").orderBy("host", "domain"), os.path.join(a.out, "beacon_features.csv"))
        cols = ["host", "domain", "n_req", "prevalence", "sanctioned", "km_cluster", "km_score", "km_score_z", "km_flag", "bkm_cluster", "bkm_score",
                "bkm_score_z", "bkm_flag", "if_score", "if_score_z", "if_flag", "km_tuned", "bkm_tuned", "if_tuned", "label", "case_id"]
        write_csv(rd("gold_beacon_scores").select(*cols).orderBy("host", "domain"), os.path.join(a.out, "beacon_scores.csv"))
        flagged = rd("gold_beacon_scores").where("km_flag + bkm_flag + if_flag > 0").select(*cols).orderBy("host", "domain")
        write_csv(flagged, os.path.join(a.out, "beacon_flagged.csv"))
        write_csv(spark.createDataFrame(ev), os.path.join(a.out, "beacon_eval.csv"))
        summary["beacon"] = dict(pairs=n, methods=msum, eval=ev)
        done("beacon", t0, pairs=n)
    # ------------------------------------------------------------ Part A: DGA
    if "dga" in tasks:
        t0 = time.time()
        f = m9.dga_features(rd("silver_dns"), C["beacon"]["window_start"], C["beacon"]["window_end"])
        lake.write(f, "gold_dga_features")
        x, prof, ev = m9.dga_cluster(rd("gold_dga_features"), rd("lk_m9_dga_labels"))
        lake.write(x.orderBy("query"), "gold_dga_scores")
        write_csv(rd("gold_dga_features").orderBy("query"), os.path.join(a.out, "dga_features.csv"))
        write_csv(rd("gold_dga_scores").where("dga_flag = 1 OR truth IS NOT NULL").select("query", "first_host", "cluster", "dga_flag", "truth", "case_id")
                  .orderBy("query"), os.path.join(a.out, "dga_flagged.csv"))
        write_csv(prof, os.path.join(a.out, "dga_clusters.csv"))
        hosts = rd("gold_dga_scores").where("dga_flag = 1").groupBy("first_host").agg(F.count("*").alias("names")).orderBy("first_host")
        write_csv(hosts, os.path.join(a.out, "dga_hosts.csv"))
        summary["dga"] = dict(names=f.count(), eval=ev)
        done("dga", t0, **ev)
    # ------------------------------------------------------------ Part A: peer groups (91 days of command lines)
    if "peer" in tasks:
        t0 = time.time()
        pw = C["peer"]["window_days"] * C["day"]
        pf91, ps91 = None, None
        pf91 = m9.peer_features(rd("silver_process"), rd("lk_atde_m1_peer_groups"))
        lake.write(pf91, "gold_peer_features_91d")
        rows91, ps91 = m9.peer_cluster(rd("gold_peer_features_91d"))
        write_csv(spark.createDataFrame(rows91).select("user", "lookup_group", "cluster", "cluster_group", "match").orderBy("user"),
                  os.path.join(a.out, "peer_groups_91d.csv"))
        pf = m9.peer_features(rd("silver_process"), rd("lk_atde_m1_peer_groups"), C["lake_end"] - pw, C["lake_end"])
        lake.write(pf, "gold_peer_features")
        rows, ps = m9.peer_cluster(rd("gold_peer_features"))
        ps["window_days"] = C["peer"]["window_days"]
        ps["contrast_91d"] = ps91
        lake.write(spark.createDataFrame(rows), "gold_peer_groups")
        write_csv(rd("gold_peer_features").orderBy("user"), os.path.join(a.out, "peer_features.csv"))
        write_csv(rd("gold_peer_groups").select("user", "lookup_group", "cluster", "cluster_group", "match").orderBy("user"),
                  os.path.join(a.out, "peer_groups.csv"))
        summary["peer"] = ps
        done("peer", t0, **ps)
    # ------------------------------------------------------------ Part B: triage
    if "triage" in tasks:
        t0 = time.time()
        feats = m9.triage_features(rd("bronze_alerts_raw"), rd("lk_m9_entity_region"))
        lake.write(feats, "gold_triage_features")
        res, scored, imp, meta, data = m9.train_triage(spark, rd("gold_triage_features"), a.mlflow)
        prod = meta["production"]
        thr = [r for r in res if r["model"] == prod][0]["threshold"]
        sc = m9.reasons(data, meta, scored["lr"], top=3) if prod.startswith("lr") else scored[prod]
        if "reasons" not in sc.columns:
            sc = m9.reasons(data, meta, scored[prod], top=3)
        allp = scored["lr"].select("alert_id", F.col("p").alias("p_lr")).join(scored["lr_weighted"].select("alert_id", F.col("p").alias("p_lr_w")), "alert_id") \
            .join(scored["gbt"].select("alert_id", F.col("p").alias("p_gbt")), "alert_id") \
            .join(scored["gbt_weighted"].select("alert_id", F.col("p").alias("p_gbt_w")), "alert_id")
        out = rd("gold_triage_features").select("alert_id", "time", "family", "detection", "entity", "source", "split", "gold", "truth", "disposition",
                                                *C["features_triage"]) \
            .join(sc.select("alert_id", F.col("p").alias("score"), "reasons"), "alert_id").join(allp, "alert_id") \
            .withColumn("model", F.lit(prod)).withColumn("threshold", F.lit(thr)).withColumn("above", (F.col("score") >= thr).cast("int")) \
            .orderBy("time", "alert_id")
        lake.write(out, "gold_triage_scores")
        write_csv(rd("gold_triage_features").drop("t_ms", "local_h").orderBy("time", "alert_id"), os.path.join(a.out, "triage_features.csv"))
        write_csv(rd("gold_triage_scores").orderBy("time", "alert_id"), os.path.join(a.out, "triage_scores.csv"))
        write_csv(spark.createDataFrame(res), os.path.join(a.out, "triage_models.csv"))
        write_csv(spark.createDataFrame(imp), os.path.join(a.out, "triage_importance.csv"))
        tr = rd("gold_triage_features").where("split = 'train'")
        mis = tr.where("truth = 1 AND disposition = 0").count()
        summary["triage"] = dict(models=res, production=prod, threshold=thr, class_weight=meta["class_weight"], train_pos=meta["train_pos"],
                                 train_neg=meta["train_neg"], train_mislabelled_incidents=mis, intercept=meta["intercept"],
                                 split_counts={r["split"]: r["count"] for r in rd("gold_triage_features").groupBy("split").count().collect()})
        done("triage", t0, production=prod, threshold=thr)
    # ------------------------------------------------------------ Part C: identity re-run and sweep (lake = 91 days, splunk = 7 days)
    if "sweep" in tasks:
        t0 = time.time()
        sv = {k: rd(k) for k in ("silver_process", "silver_logon", "silver_proxy", "silver_dns")}
        ch = None
        for wh in C["identity_windows_h"]:
            c = m9.identity_chains(rd("bronze_m3_stage_hits"), wh)
            ch = c if ch is None else ch.unionByName(c)
        lake.write(ch, "gold_identity_chains")
        write_csv(rd("gold_identity_chains").orderBy("window_h", "identity"), os.path.join(a.out, "identity_chains.csv"))
        summary["identity"] = {str(w): rd("gold_identity_chains").where(f"window_h = {w}").count() for w in C["identity_windows_h"]}
        for name, st in (("lake", C["lake_start"]), ("splunk", C["splunk_start"])):
            con = m9.sweep(sv, rd("lk_m9_asn_blocks"), st, C["lake_end"])
            lake.write(con, f"gold_sweep_contrib_{name}")
            daily, ent = m9.sweep_summary(rd(f"gold_sweep_contrib_{name}"))
            lake.write(daily, f"gold_sweep_daily_{name}")
            lake.write(ent, f"gold_sweep_entities_{name}")
            write_csv(rd(f"gold_sweep_contrib_{name}").orderBy("host", "day", "rule"), os.path.join(a.out, f"sweep_contrib_{name}.csv"))
            write_csv(rd(f"gold_sweep_entities_{name}").orderBy(F.desc("total"), "host"), os.path.join(a.out, f"sweep_entities_{name}.csv"))
            write_csv(rd(f"gold_sweep_daily_{name}").orderBy("host", "day"), os.path.join(a.out, f"sweep_daily_{name}.csv"))
            summary[f"sweep_{name}"] = dict(contributions=rd(f"gold_sweep_contrib_{name}").count(),
                                            campaigns=[r["host"] for r in rd(f"gold_sweep_entities_{name}").where("campaign = 1").orderBy("host").collect()],
                                            notable_days=rd(f"gold_sweep_daily_{name}").where(f"day_score >= {C['notable_day']}").count())
        done("sweep", t0, identity=summary["identity"], lake=summary["sweep_lake"], splunk=summary["sweep_splunk"])
    # ------------------------------------------------------------ Part C: publish to the Splunk risk index
    if "publish" in tasks:
        t0 = time.time()
        ts = rd("gold_triage_scores").where("split = 'test' AND above = 1")
        tri = ts.select(F.col("time").cast("double").alias("t"), "entity", F.lit("triage_score").alias("contributor"), "detection", "score", "reasons", "alert_id") \
            .select("t", F.col("entity").alias("risk_object"), F.when(F.col("entity").rlike(r"^(wks|srv|ws)-"), "system").otherwise("user").alias("risk_object_type"),
                    F.round(F.col("score") * 100, 0).cast("double").alias("risk_score"), "contributor", F.col("reasons").alias("threat_object"),
                    F.lit("").alias("mitre_attack"), F.concat_ws(":", F.lit("triage"), "alert_id").alias("hit_id"))
        bs = rd("gold_beacon_scores").where("km_tuned + bkm_tuned + if_tuned >= 2")
        bcn = bs.select(F.lit(float(C["lake_end"] - 1)).alias("t"), F.col("host").alias("risk_object"), F.lit("system").alias("risk_object_type"),
                        F.lit(40.0).alias("risk_score"), F.lit("beacon_outlier").alias("contributor"), F.col("domain").alias("threat_object"),
                        F.lit("T1071.001").alias("mitre_attack"), F.concat_ws(":", F.lit("beacon"), "host", "domain").alias("hit_id"))
        ce = rd("gold_sweep_entities_lake").where("campaign = 1")
        cmp_ = ce.select(F.lit(float(C["lake_end"] - 1)).alias("t"), F.col("host").alias("risk_object"), F.lit("system").alias("risk_object_type"),
                         F.lit(float(C["notable_day"])).alias("risk_score"), F.lit("lake_sweep_campaign").alias("contributor"),
                         F.col("rule_list").alias("threat_object"), F.lit("").alias("mitre_attack"),
                         F.concat_ws(":", F.lit("campaign"), "host", "first_day", "last_day").alias("hit_id"))
        risk = m9.risk_events(spark, tri, bcn, cmp_, a.run_id)
        if lake.exists("gold_risk_outbox"):   # a re-run of the same run id replaces that run's rows (fault F-03: stale rows survived a merge)
            if os.environ.get("DATABRICKS_RUNTIME_VERSION"):
                spark.sql(f"DELETE FROM {lake.name('gold_risk_outbox')} WHERE job_run_id = '{a.run_id}'")
            else:
                from deltalake import DeltaTable
                DeltaTable(lake.path("gold_risk_outbox")).delete(f"job_run_id = '{a.run_id}'")
        lake.merge(risk, "gold_risk_outbox", ["risk_id"])
        rows = rd("gold_risk_outbox").where(F.col("job_run_id") == a.run_id).orderBy("event_time", "risk_id").collect()
        lines = P.to_ndjson(rows)
        with open(os.path.join(a.out, "risk_events.ndjson"), "w") as f:
            f.write("\n".join(lines) + "\n")
        summary["publish"] = dict(events=len(lines), triage=tri.count(), beacon=bcn.count(), campaign=cmp_.count(),
                                  outbox_rows=rd("gold_risk_outbox").count(), outbox_version=lake.version("gold_risk_outbox"))
        done("publish", t0, **summary["publish"])
    summary["run_id"] = a.run_id
    summary["seconds"] = round(time.time() - T0, 1)
    jdump(summary, os.path.join(a.out, "run_summary.json"))
    jdump(log, os.path.join(a.out, "run_log.json"))
    return summary


if __name__ == "__main__":
    main()
