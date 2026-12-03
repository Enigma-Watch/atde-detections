"""ATDE Module 9: Databricks ML and data-driven detection at lake scale.

Part A  beacon features from Squid proxy logs, three outlier methods on the same feature set (Spark KMeans, Spark bisecting KMeans, scikit-learn
        IsolationForest scored through a pandas UDF), DGA clustering on Zeek DNS, peer groups clustered from Defender command lines.
Part B  triage model on the labelled alert set (Modules 1, 3, 4, 5): logistic regression and gradient-boosted trees, with and without class weights.
Part C  scores published to the Splunk risk index; a 91-day multi-source sweep and the Module 3 identity-chain re-run.

Every parameter comes from conf/atde_m9.json. Spark computes; Delta stores (io.Lake). Results are rounded half up to 4 decimals before they are
written, so the reference engine and SPL compare cell for cell.
"""
import json
import math
import os

from pyspark.sql import Window
from pyspark.sql import functions as F
from pyspark.sql import types as T

CONF = json.load(open(os.path.join(os.path.dirname(__file__), "..", "..", "conf", "atde_m9.json")))
SQUID_RX = r"^(\d+\.\d+)\s+(\d+)\s+(\S+)\s+(\S+)/(\d+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)/(\S+)\s+(\S+)$"


def day_col(c):
    return F.date_format(F.timestamp_seconds(F.floor(c)), "yyyy-MM-dd")


# ================================================================ landing and silver
def land(spark, raw, lookups):
    """Bronze: the raw files as they arrive. Returns a dict of DataFrames."""
    out = {}
    out["bronze_proxy"] = spark.read.text(os.path.join(raw, "squid_access.log")).withColumnRenamed("value", "raw")
    for n in ("zeek_dns", "mde_process", "mde_logon"):
        out["bronze_" + n.split("_", 1)[1]] = spark.read.text(os.path.join(raw, n + ".ndjson")).withColumnRenamed("value", "raw")
    for n in ("alerts_raw", "m3_stage_hits"):
        p = os.path.join(raw, n + ".csv")
        if os.path.exists(p):
            out["bronze_" + n] = spark.read.option("header", True).option("inferSchema", True).csv(p)
    for n in ("m9_asset_inventory", "m9_sanctioned_domains", "m9_beacon_labels", "m9_dga_labels", "atde_m1_peer_groups", "m9_asn_blocks",
              "m9_entity_region"):
        out["lk_" + n] = spark.read.option("header", True).option("inferSchema", True).csv(os.path.join(lookups, n + ".csv"))
    return out


def silver(b):
    inv = b["lk_m9_asset_inventory"].select(F.col("ip").alias("src_ip"), "host")
    p = b["bronze_proxy"].select(*[F.regexp_extract("raw", SQUID_RX, i).alias(n) for i, n in enumerate(
        ["t", "elapsed", "src_ip", "action", "status", "bytes", "method", "url", "user", "hier", "dest_ip", "ctype"], start=1)])
    p = (p.withColumn("t", F.col("t").cast("double")).withColumn("bytes", F.col("bytes").cast("long")).withColumn("status", F.col("status").cast("int"))
         .withColumn("domain", F.lower(F.regexp_extract("url", r"^(?:[a-z]+://)?([^/:]+)", 1))).join(inv, "src_ip", "left")
         .withColumn("day", day_col("t")))
    j = F.col("raw")
    d = b["bronze_dns"].select(
        F.get_json_object(j, "$.ts").cast("double").alias("t"), F.get_json_object(j, "$['id.orig_h']").alias("src_ip"),
        F.lower(F.get_json_object(j, "$.query")).alias("query"), F.get_json_object(j, "$.rcode_name").alias("rcode_name"))
    d = d.join(inv, "src_ip", "left").withColumn("day", day_col("t"))
    # label: the longest label before the TLD (ties: the leftmost), so www.<name>.example and <hash>.lic-check.<vendor>.example keep their
    # distinctive part; sld: the second-level label (the registered name)
    d = d.withColumn("labels", F.split("query", r"\.")) \
        .withColumn("label", F.aggregate(F.slice("labels", 1, F.size("labels") - 1), F.lit(""),
                                         lambda acc, x: F.when(F.length(x) > F.length(acc), x).otherwise(acc))) \
        .withColumn("sld", F.element_at("labels", -2)).drop("labels")

    def mde(df, fields):
        cols = [F.get_json_object("raw", f"$.properties.{f}").alias(f) for f in fields]
        x = df.select(*cols)
        return x.withColumn("t", F.unix_micros(F.to_timestamp("Timestamp")) / 1e6) \
            .withColumn("host", F.lower(F.regexp_extract("DeviceName", r"^([^.]+)", 1))).withColumn("day", day_col("t"))
    pr = mde(b["bronze_process"], ["Timestamp", "DeviceName", "FileName", "ProcessCommandLine", "AccountName", "InitiatingProcessFileName"])
    lg = mde(b["bronze_logon"], ["Timestamp", "DeviceName", "LogonType", "AccountName", "RemoteIP", "RemoteIPType"])
    return dict(silver_proxy=p, silver_dns=d, silver_process=pr, silver_logon=lg)


def r4(c):
    return F.round(c, 4)


# ================================================================ Part A: beacon features
def shannon(df, keys, val):
    """Shannon entropy (bits) of the distribution of `val` within each group of `keys`."""
    c = df.groupBy(*keys, val).count()
    w = Window.partitionBy(*keys)
    c = c.withColumn("p", F.col("count") / F.sum("count").over(w))
    return c.groupBy(*keys).agg((-F.sum(F.col("p") * F.log2("p"))).alias("H"))


def char_entropy(df, key, text_col):
    ch = df.select(key, F.explode(F.split(F.col(text_col), "")).alias("ch")).where(F.col("ch") != "")
    return shannon(ch, [key], "ch")


def beacon_features(proxy, start, end):
    cfg = CONF["beacon"]
    p = proxy.where((F.col("t") >= start) & (F.col("t") < end) & F.col("host").isNotNull())
    prev = p.groupBy("domain").agg(F.countDistinct("host").alias("prevalence"))
    w = Window.partitionBy("host", "domain").orderBy("t")
    iv = p.withColumn("iv", F.col("t") - F.lag("t").over(w)).where(F.col("iv").isNotNull())
    # lower median of the intervals: position floor((n-1)/2) in sorted order (the same definition in SPL and in the reference engine)
    wr = Window.partitionBy("host", "domain").orderBy("iv")
    iv = iv.withColumn("rk", F.row_number().over(wr)).withColumn("nn", F.count("*").over(Window.partitionBy("host", "domain")))
    med = iv.where(F.col("rk") == F.floor((F.col("nn") - 1) / 2) + 1).select("host", "domain", F.col("iv").alias("iv_median"))
    ivs = iv.join(med, ["host", "domain"]).groupBy("host", "domain").agg(
        F.avg("iv").alias("iv_mean"), F.stddev_pop("iv").alias("iv_std"), F.first("iv_median").alias("iv_median"),
        F.avg((F.abs(F.col("iv") - F.col("iv_median")) <= cfg["reg_tol"] * F.col("iv_median")).cast("double")).alias("regularity"))
    base = p.groupBy("host", "domain").agg(F.count("*").alias("n_req"), F.avg("bytes").alias("bytes_mean"), F.stddev_pop("bytes").alias("bytes_std"),
                                           F.min("user").alias("user"))
    hours = shannon(p.withColumn("hr", F.hour(F.timestamp_seconds(F.floor("t")))), ["host", "domain"], "hr").withColumnRenamed("H", "hour_entropy")
    sld = p.select("domain").distinct().withColumn("sld", F.element_at(F.split("domain", r"\."), -2))
    lab = char_entropy(sld, "domain", "sld").withColumnRenamed("H", "label_entropy")
    f = (base.where(F.col("n_req") >= cfg["min_requests"]).join(ivs, ["host", "domain"]).join(hours, ["host", "domain"]).join(lab, "domain")
         .join(prev, "domain"))
    f = f.select("host", "domain", "user", "n_req", "prevalence",
                 r4(F.col("iv_mean")).alias("iv_mean"), r4(F.col("iv_median")).alias("iv_median"),
                 r4(F.col("iv_std") / F.col("iv_mean")).alias("iv_cv"), r4("regularity").alias("regularity"),
                 r4(F.col("bytes_std") / F.col("bytes_mean")).alias("bytes_cv"), r4("hour_entropy").alias("hour_entropy"),
                 r4("label_entropy").alias("label_entropy"), r4(F.log10("n_req")).alias("log_req"))
    return f.orderBy("host", "domain")


def _scale(df, cols):
    from pyspark.ml.feature import StandardScaler, VectorAssembler
    va = VectorAssembler(inputCols=cols, outputCol="raw_vec")
    x = va.transform(df)
    sc = StandardScaler(inputCol="raw_vec", outputCol="features", withMean=True, withStd=True).fit(x)
    return sc.transform(x), sc


def _robust_flag(df, score_col, z):
    """flag = (score - median) / (1.4826 * MAD) >= z. Median and MAD are exact lower medians (collected: one value per pair)."""
    vals = sorted(r[0] for r in df.select(score_col).collect())
    med = vals[(len(vals) - 1) // 2]
    dev = sorted(abs(v - med) for v in vals)
    mad = dev[(len(dev) - 1) // 2] or 1e-9
    return df.withColumn(score_col + "_z", r4((F.col(score_col) - F.lit(med)) / F.lit(1.4826 * mad))) \
        .withColumn(score_col.replace("score", "flag"), (F.col(score_col + "_z") >= z).cast("int")), dict(median=med, mad=mad)


def outlier_scores(spark, feats):
    """Three unsupervised methods on the same standardized beacon features. Returns the scored DataFrame and the model summary."""
    from pyspark.ml.clustering import BisectingKMeans, KMeans
    cfg = CONF["beacon"]
    cols = CONF["features_beacon"]
    x, scaler = _scale(feats.coalesce(1), cols)
    summary = {}
    n = x.count()
    for name, algo in (("km", KMeans(k=cfg["k"], seed=cfg["seed"], maxIter=cfg["max_iter"], featuresCol="features", predictionCol="km_cluster")),
                       ("bkm", BisectingKMeans(k=cfg["k"], seed=cfg["seed"], maxIter=cfg["max_iter"], featuresCol="features",
                                               predictionCol="bkm_cluster"))):
        m = algo.fit(x)
        x = m.transform(x)
        centers = [list(map(float, c)) for c in m.clusterCenters()]
        sizes = {r[0]: r[1] for r in x.groupBy(name + "_cluster").count().collect()}
        large = [i for i in range(len(centers)) if sizes.get(i, 0) >= cfg["large_cluster"] * n]
        cen = [centers[i] for i in large]

        @F.udf(T.DoubleType())
        def dist(v, cen=cen):
            return float(min(math.sqrt(sum((a - b) ** 2 for a, b in zip(v, c))) for c in cen))
        x = x.withColumn(name + "_score", r4(dist("features")))
        summary[name] = dict(k=cfg["k"], sizes={str(k): v for k, v in sorted(sizes.items())}, large_clusters=large)
    # IsolationForest: a single-node model, trained once on the driver and scored at scale through a pandas UDF
    import numpy as np
    import pandas as pd
    from sklearn.ensemble import IsolationForest
    pdf = x.select(*cols).toPandas()
    mu, sd = scaler.mean.toArray(), scaler.std.toArray()
    Xs = (pdf[cols].to_numpy(dtype=float) - mu) / sd
    iforest = IsolationForest(n_estimators=cfg["if_trees"], max_samples=min(cfg["if_sample"], len(Xs)), random_state=cfg["if_seed"]).fit(Xs)
    model_state = (iforest, mu, sd)   # serverless (Spark Connect) has no SparkContext: the UDF closure carries the model

    @F.pandas_udf(T.DoubleType())
    def if_score(*cs: pd.Series) -> pd.Series:
        model, m_, s_ = model_state
        X = (np.column_stack([c.to_numpy(dtype=float) for c in cs]) - m_) / s_
        return pd.Series(-model.score_samples(X))
    x = x.withColumn("if_score", r4(if_score(*[F.col(c) for c in cols])))
    summary["if"] = dict(trees=cfg["if_trees"], max_samples=min(cfg["if_sample"], len(Xs)), seed=cfg["if_seed"])
    for m in ("km", "bkm", "if"):
        x, st = _robust_flag(x, m + "_score", cfg["robust_z"])
        summary[m].update(robust=st)
    return x.drop("raw_vec", "features"), summary


def beacon_eval(scored, sanctioned, labels):
    cfg = CONF["beacon"]
    s = scored.join(sanctioned.select("domain", F.lit(1).alias("sanctioned")), "domain", "left").fillna(0, ["sanctioned"])
    s = s.withColumn("tuned_ok", ((F.col("sanctioned") == 0) & (F.col("prevalence") <= cfg["rare_hosts"])).cast("int"))
    for m in ("km", "bkm", "if"):
        s = s.withColumn(m + "_tuned", F.col(m + "_flag") * F.col("tuned_ok"))
    s = s.join(labels.select("host", "domain", "label", "case_id"), ["host", "domain"], "left")
    rows = []
    for m in ("km", "bkm", "if"):
        for mode in ("flag", "tuned"):
            c = m + "_" + mode
            r = s.agg(F.sum(c).alias("flagged"),
                      F.sum(F.when((F.col(c) == 1) & F.col("label").isNotNull(), 1).otherwise(0)).alias("flagged_labelled"),
                      F.sum(F.when((F.col(c) == 1) & (F.col("label") == "malicious"), 1).otherwise(0)).alias("tp"),
                      F.sum(F.when((F.col(c) == 1) & F.col("label").isNull(), 1).otherwise(0)).alias("unlabelled"),
                      F.sum(F.when(F.col("label") == "malicious", 1).otherwise(0)).alias("malicious_scored")).collect()[0].asDict()
            rows.append(dict(method=m, mode="untuned" if mode == "flag" else "tuned", **r))
    for r in rows:
        r["precision"] = round(r["tp"] / r["flagged_labelled"], 4) if r["flagged_labelled"] else 0.0
        r["recall"] = round(r["tp"] / r["malicious_scored"], 4) if r["malicious_scored"] else 0.0
    return s, rows


# ================================================================ Part A: DGA
def dga_features(dns, start, end):
    d = dns.where((F.col("t") >= start) & (F.col("t") < end) & F.col("host").isNotNull() & (F.length("label") >= CONF["dga"]["min_len"]))
    names = d.groupBy("query", "label").agg(F.avg((F.col("rcode_name") == "NXDOMAIN").cast("double")).alias("nx"),
                                            F.countDistinct("host").alias("hosts"), F.count("*").alias("lookups"), F.min("host").alias("first_host"))
    ent = char_entropy(names.select("query", "label"), "query", "label").withColumnRenamed("H", "entropy")
    f = names.join(ent, "query").withColumn("len", F.length("label")) \
        .withColumn("digit_ratio", F.length(F.regexp_replace("label", r"[^0-9]", "")) / F.col("len")) \
        .withColumn("vowel_ratio", F.length(F.regexp_replace("label", r"[^aeiou]", "")) / F.col("len")) \
        .withColumn("max_consonant_run", F.array_max(F.transform(F.split("label", r"[aeiou0-9\-]"), lambda s: F.length(s))))
    return f.select("query", "label", "first_host", "hosts", "lookups", "len", r4("entropy").alias("entropy"), r4("digit_ratio").alias("digit_ratio"),
                    r4("vowel_ratio").alias("vowel_ratio"), F.col("max_consonant_run").cast("int").alias("max_consonant_run"), r4("nx").alias("nx")) \
        .orderBy("query")


def dga_cluster(feats, labels):
    from pyspark.ml.clustering import KMeans
    cfg = CONF["dga"]
    x, _ = _scale(feats.coalesce(1).withColumn("len", F.col("len").cast("double")).withColumn("max_consonant_run", F.col("max_consonant_run").cast("double")),
                  CONF["features_dga"])
    m = KMeans(k=cfg["k"], seed=cfg["seed"], featuresCol="features", predictionCol="cluster").fit(x)
    x = m.transform(x)
    prof = x.groupBy("cluster").agg(F.count("*").alias("names"), r4(F.avg("entropy")).alias("entropy"), r4(F.avg("nx")).alias("nx"),
                                    r4(F.avg("len")).alias("len"), r4(F.avg("digit_ratio")).alias("digit_ratio")).orderBy("cluster")
    # a DGA cluster is any cluster whose names mostly fail to resolve (centroid NXDOMAIN share >= 0.5): the clusters separate name shapes,
    # resolution separates intent
    dga_c = sorted(r["cluster"] for r in prof.collect() if r["nx"] >= 0.5)
    x = x.withColumn("dga_flag", F.col("cluster").isin(dga_c).cast("int")).drop("raw_vec", "features")
    x = x.join(labels.select("query", "label", "case_id").withColumnRenamed("label", "truth"), "query", "left")
    ev = x.agg(F.sum("dga_flag").alias("flagged"), F.sum(F.when((F.col("dga_flag") == 1) & (F.col("truth") == "dga"), 1).otherwise(0)).alias("tp"),
               F.sum(F.when(F.col("truth") == "dga", 1).otherwise(0)).alias("dga_names")).collect()[0].asDict()
    ev.update(precision=round(ev["tp"] / ev["flagged"], 4) if ev["flagged"] else 0.0, recall=round(ev["tp"] / ev["dga_names"], 4) if ev["dga_names"] else 0.0,
              dga_clusters=dga_c)
    return x, prof, ev


# ================================================================ Part A: peer groups from command lines
def classify_cmd(col):
    expr = F.lit("other")
    for fam, rx in reversed(CONF["cmd_rx"]):
        expr = F.when(F.lower(col).rlike(rx), F.lit(fam)).otherwise(expr)
    return expr


def peer_features(process, lookup, start=None, end=None):
    """Command-family shares per user over [start, end). The lab clusters the last 30 days (what a user does now) and compares 91 days."""
    users = lookup.select(F.lower("user").alias("user"), "peer_group")
    if start is not None:
        process = process.where((F.col("t") >= start) & (F.col("t") < end))
    p = process.withColumn("user", F.lower("AccountName")).join(users, "user").withColumn("family", classify_cmd(F.col("ProcessCommandLine")))
    tot = p.groupBy("user").agg(F.count("*").alias("cmds"))
    fams = CONF["cmd_families"]
    piv = p.groupBy("user").pivot("family", fams).count().fillna(0)
    f = piv.join(tot, "user").join(users, "user").where(F.col("cmds") >= CONF["peer"]["min_cmds"])
    for fa in fams:
        f = f.withColumn(fa, r4(F.col(fa) / F.col("cmds")))
    return f.select("user", "peer_group", "cmds", *fams).orderBy("user")


def ari(a, b):
    """Adjusted Rand index of two labelings (pure Python; equals sklearn.metrics.adjusted_rand_score)."""
    from collections import Counter
    n = len(a)
    comb = lambda k: k * (k - 1) / 2  # noqa: E731
    sij = sum(comb(v) for v in Counter(zip(a, b)).values())
    sa = sum(comb(v) for v in Counter(a).values())
    sb = sum(comb(v) for v in Counter(b).values())
    exp = sa * sb / comb(n)
    mx = (sa + sb) / 2
    return 0.0 if mx == exp else (sij - exp) / (mx - exp)


def peer_cluster(feats):
    from pyspark.ml.clustering import KMeans
    from pyspark.ml.feature import VectorAssembler
    fams = CONF["cmd_families"]
    from pyspark.ml.evaluation import ClusteringEvaluator
    x = VectorAssembler(inputCols=fams, outputCol="features").transform(feats.coalesce(1))
    ev = ClusteringEvaluator(featuresCol="features", predictionCol="cluster")
    sil = {}
    for k in range(CONF["peer"]["k_min"], CONF["peer"]["k_max"] + 1):
        sil[k] = round(ev.evaluate(KMeans(k=k, seed=CONF["peer"]["seed"], featuresCol="features", predictionCol="cluster").fit(x).transform(x)), 4)
    kbest = max(sil, key=lambda k: (sil[k], -k))
    m = KMeans(k=kbest, seed=CONF["peer"]["seed"], featuresCol="features", predictionCol="cluster").fit(x)
    x = m.transform(x).drop("features")
    rows = x.select("user", "peer_group", "cluster").orderBy("user").collect()
    from collections import Counter
    maj = {}
    for c in sorted({r["cluster"] for r in rows}):
        cnt = Counter(r["peer_group"] for r in rows if r["cluster"] == c)
        maj[c] = sorted(cnt.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
    out = [dict(user=r["user"], lookup_group=r["peer_group"], cluster=r["cluster"], cluster_group=maj[r["cluster"]],
                match=int(maj[r["cluster"]] == r["peer_group"])) for r in rows]
    score = round(ari([r["peer_group"] for r in rows], [r["cluster"] for r in rows]), 4)
    return out, dict(ari=score, users=len(rows), mismatches=[o["user"] for o in out if not o["match"]], k=kbest,
                    silhouette={str(k): v for k, v in sil.items()})


# ================================================================ Part B: triage
def triage_features(alerts, region):
    off = CONF["region_offset_h"]
    a = alerts.withColumn("t_ms", (F.col("time") * 1000).cast("long")).join(region.withColumnRenamed("entity", "entity_r"),
                                                                            F.col("entity") == F.col("entity_r"), "left")
    a = a.withColumn("region", F.coalesce("region", F.lit("US"))).drop("entity_r")
    a = a.withColumn("local_h", F.pmod(F.floor(F.col("time") / 3600) + F.when(F.col("region") == "IN", off["IN"]).when(F.col("region") == "DE", off["DE"])
                                       .otherwise(off["US"]), F.lit(24.0)))
    a = a.withColumn("off_hours", ((F.col("local_h") < 7) | (F.col("local_h") >= 19)).cast("int"))
    w30 = Window.partitionBy("entity").orderBy("t_ms").rangeBetween(-30 * 86400000, -1)
    w7 = Window.partitionBy("entity").orderBy("t_ms").rangeBetween(-7 * 86400000, 0)
    wall = Window.partitionBy("entity").orderBy("t_ms", "alert_id").rowsBetween(Window.unboundedPreceding, -1)   # alert_id breaks same-ms ties (F-04)
    a = a.withColumn("entity_alerts_30d", F.count("*").over(w30)).withColumn("families_7d", F.size(F.collect_set("family").over(w7))) \
        .withColumn("first_on_entity", (F.count("*").over(wall) == 0).cast("int")) \
        .withColumn("artifact_prevalence_log", r4(F.log10("artifact_prevalence")))
    for fam in ("m1", "m3", "m4", "m5"):
        a = a.withColumn("fam_" + fam, (F.col("family") == fam).cast("int"))
    se, ve = CONF["split_train_end"], CONF["split_valid_end"]
    a = a.withColumn("split", F.when(F.col("time") < se, "train").when(F.col("time") < ve, "valid").otherwise("test"))
    return a.withColumn("label", F.col("disposition").cast("double")).orderBy("time", "alert_id")


def _auc(rows):
    """AUC-ROC (rank, ties averaged) and AUC-PR (average precision) from (score, label) pairs; pure Python, used by job and engine alike."""
    rows = sorted(rows, key=lambda r: -r[0])
    P = sum(1 for _, y in rows if y == 1)
    N = len(rows) - P
    if P == 0 or N == 0:
        return 0.0, 0.0
    # ROC via Mann-Whitney U with average ranks
    asc = sorted(rows, key=lambda r: r[0])
    ranks, i = [0.0] * len(asc), 0
    while i < len(asc):
        j = i
        while j + 1 < len(asc) and asc[j + 1][0] == asc[i][0]:
            j += 1
        for k in range(i, j + 1):
            ranks[k] = (i + j) / 2 + 1
        i = j + 1
    rp = sum(r for r, (_, y) in zip(ranks, asc) if y == 1)
    roc = (rp - P * (P + 1) / 2) / (P * N)
    # average precision, ties processed as one block
    ap, tp, fp, prev_rec, i = 0.0, 0, 0, 0.0, 0
    while i < len(rows):
        j = i
        while j + 1 < len(rows) and rows[j + 1][0] == rows[i][0]:
            j += 1
        for k in range(i, j + 1):
            tp += rows[k][1] == 1
            fp += rows[k][1] == 0
        rec = tp / P
        ap += (rec - prev_rec) * (tp / (tp + fp))
        prev_rec = rec
        i = j + 1
    return round(roc, 4), round(ap, 4)


def threshold_for_recall(rows, target):
    """Highest score threshold whose recall (score >= threshold) on these rows reaches the target."""
    P = sum(y for _, y in rows)
    tp = 0
    for s, y in sorted(rows, key=lambda r: -r[0]):
        tp += y
        if P and tp / P >= target:
            return s
    return 0.0


def train_triage(spark, feats, mlflow_dir=None):
    from pyspark.ml.classification import GBTClassifier, LogisticRegression
    from pyspark.ml.feature import VectorAssembler
    cfg = CONF["triage"]
    cols = CONF["features_triage"]
    va = VectorAssembler(inputCols=cols, outputCol="features")
    data = va.transform(feats.withColumn("risk_score", F.col("risk_score").cast("double"))).coalesce(1)
    train = data.where(F.col("split") == "train")
    pos = train.where(F.col("label") == 1).count()
    neg = train.count() - pos
    wpos = round(neg / pos, 4)
    data = data.withColumn("w", F.when(F.col("label") == 1, F.lit(wpos)).otherwise(F.lit(1.0)))
    train = data.where(F.col("split") == "train")
    models = {
        "lr": LogisticRegression(featuresCol="features", labelCol="label", regParam=cfg["lr_reg"], maxIter=cfg["lr_iter"]),
        "lr_weighted": LogisticRegression(featuresCol="features", labelCol="label", weightCol="w", regParam=cfg["lr_reg"], maxIter=cfg["lr_iter"]),
        "gbt": GBTClassifier(featuresCol="features", labelCol="label", maxIter=cfg["gbt_iter"], maxDepth=cfg["gbt_depth"], seed=cfg["seed"]),
        "gbt_weighted": GBTClassifier(featuresCol="features", labelCol="label", weightCol="w", maxIter=cfg["gbt_iter"], maxDepth=cfg["gbt_depth"],
                                      seed=cfg["seed"]),
    }
    p1 = F.udf(lambda v: float(round(float(v[1]), 6)), T.DoubleType())
    res, scored, fitted = [], {}, {}
    for name, est in models.items():
        m = est.fit(train)
        # Spark Connect (serverless) keeps fitted models in a server-side cache that can evict them: read what we need now and
        # keep the scores as data, not as a lazy plan that would call the model again later
        if name == "lr":
            fitted[name] = dict(coefficients=[float(v) for v in m.coefficients], intercept=float(m.intercept))
        elif name == "gbt":
            fitted[name] = dict(featureImportances=[float(v) for v in m.featureImportances.toArray()])
        s = m.transform(data).withColumn("p", p1("probability")).select("alert_id", "split", "label", "truth", "gold", "p")
        rows = s.collect()
        scored[name] = spark.createDataFrame(rows, schema=s.schema)
        get = lambda sp, lab: [(r["p"], int(r[lab])) for r in rows if r["split"] == sp]  # noqa: E731
        thr = threshold_for_recall(get("valid", "label"), cfg["recall_target"])
        rec = dict(model=name, threshold=thr, class_weight=wpos if name.endswith("weighted") else 1.0)
        rec["train_auc_roc_weak"], _ = _auc(get("train", "label"))
        rec["valid_auc_roc_weak"], _ = _auc(get("valid", "label"))
        rec["gap"] = round(rec["train_auc_roc_weak"] - rec["valid_auc_roc_weak"], 4)
        for sp in ("valid", "test"):
            roc, pr = _auc(get(sp, "truth"))
            rr = get(sp, "truth")
            flagged = [y for s_, y in rr if s_ >= thr]
            P = sum(y for _, y in rr)
            rec.update({f"{sp}_auc_roc": roc, f"{sp}_auc_pr": pr, f"{sp}_alerts": len(rr), f"{sp}_tp": P,
                        f"{sp}_queue": len(flagged), f"{sp}_queue_share": round(len(flagged) / len(rr), 4) if rr else 0.0,
                        f"{sp}_caught": sum(flagged), f"{sp}_recall": round(sum(flagged) / P, 4) if P else 0.0,
                        f"{sp}_precision": round(sum(flagged) / len(flagged), 4) if flagged else 0.0,
                        f"{sp}_baseline_accuracy": round((len(rr) - P) / len(rr), 4) if rr else 0.0})
        res.append(rec)
        if mlflow_dir:
            _mlflow(mlflow_dir, name, est, rec)
    # production rule, fixed before the test window is looked at: among models whose train-to-validation AUC gap (weak labels) is at most
    # max_gap, the best validation AUC-PR; a model that fits the history much better than it predicts the next fortnight is overfitting
    ok = [r for r in res if r["gap"] <= cfg["max_gap"]] or res
    best = max(ok, key=lambda r: (r["valid_auc_pr"], r["valid_auc_roc"]))["model"]
    # explainability: GBT feature importance; LR standardized coefficient magnitude
    stats = train.select(*[F.stddev_pop(c).alias(c) for c in cols] + [F.avg(c).alias("mu_" + c) for c in cols]).collect()[0].asDict()
    imp = []
    lr = fitted["lr"]
    gbt = fitted["gbt"]
    for i, c in enumerate(cols):
        imp.append(dict(feature=c, lr_coef=round(float(lr["coefficients"][i]), 4), lr_std_importance=round(abs(float(lr["coefficients"][i])) * (stats[c] or 0), 4),
                        gbt_importance=round(float(gbt["featureImportances"][i]), 4)))
    meta = dict(production=best, class_weight=wpos, train_pos=pos, train_neg=neg, intercept=round(float(lr["intercept"]), 4),
                mu={c: stats["mu_" + c] for c in cols}, coef={c: float(lr["coefficients"][i]) for i, c in enumerate(cols)})
    return res, scored, imp, meta, data


def _mlflow(d, name, est, rec):
    try:
        import mlflow
        mlflow.set_tracking_uri("file:" + os.path.abspath(d))
        mlflow.set_experiment("atde_m9_triage")
        with mlflow.start_run(run_name=name):
            mlflow.log_params({k: str(v) for k, v in est.extractParamMap().items() if k.name in ("regParam", "maxIter", "maxDepth", "seed", "weightCol")}
                              | {"model": name})
            mlflow.log_metrics({k: float(v) for k, v in rec.items() if isinstance(v, (int, float)) and k != "model"})
    except Exception as e:  # MLflow is tracking only; the job never fails because of it
        print("mlflow tracking skipped:", e)


def reasons(data, meta, scored_prod, top=3):
    """Per-alert explanation: the three features with the largest positive contribution coef * (x - mean) in the logistic regression."""
    cols = CONF["features_triage"]
    mu, coef = meta["mu"], meta["coef"]
    contrib = [((F.col(c).cast("double") - F.lit(mu[c])) * F.lit(coef[c])).alias("c_" + c) for c in cols]
    x = data.select("alert_id", *contrib)
    arr = F.array(*[F.struct(F.round(F.col("c_" + c), 4).alias("v"), F.lit(c).alias("f")) for c in cols])
    x = x.withColumn("srt", F.sort_array(arr, asc=False))
    x = x.withColumn("reasons", F.concat_ws(";", *[F.concat(F.col("srt")[i]["f"], F.lit("="), F.col("srt")[i]["v"].cast("string")) for i in range(top)]))
    return scored_prod.join(x.select("alert_id", "reasons"), "alert_id")


# ================================================================ Part C: identity chain re-run, sweep, publish
def identity_chains(stage_hits, window_h):
    """Module 3 chain on the re-landed stage hits: stage 1, then the first stage 2 after it, then the first stage 3 after that, all within the
    window from stage 1. One chain per stage-1 hit; the first stage-1 hit of an identity that completes is reported."""
    h = stage_hits.withColumn("t", F.unix_timestamp(F.to_timestamp("time")).cast("double"))
    s1 = h.where("stage = 1").select("identity", F.col("t").alias("t1"), F.col("points").alias("p1"))
    s2 = h.where("stage = 2").select("identity", F.col("t").alias("t2"), F.col("points").alias("p2"))
    s3 = h.where("stage = 3").select("identity", F.col("t").alias("t3"), F.col("points").alias("p3"))
    W_ = window_h * 3600
    c = s1.join(s2, "identity").where((F.col("t2") > F.col("t1")) & (F.col("t2") - F.col("t1") <= W_))
    c = c.withColumn("r2", F.row_number().over(Window.partitionBy("identity", "t1").orderBy("t2"))).where("r2 = 1")
    c = c.join(s3, "identity").where((F.col("t3") > F.col("t2")) & (F.col("t3") - F.col("t1") <= W_))
    c = c.withColumn("r3", F.row_number().over(Window.partitionBy("identity", "t1").orderBy("t3"))).where("r3 = 1")
    c = c.withColumn("r1", F.row_number().over(Window.partitionBy("identity").orderBy("t1"))).where("r1 = 1")
    fmt = lambda col: F.date_format(F.timestamp_seconds(col), "yyyy-MM-dd'T'HH:mm:ss'Z'")  # noqa: E731
    return c.select(F.lit(window_h).alias("window_h"), "identity", fmt("t1").alias("s1_time"), fmt("t2").alias("s2_time"), fmt("t3").alias("s3_time"),
                    r4((F.col("t3") - F.col("t1")) / 3600).alias("span_h"), (F.col("p1") + F.col("p2") + F.col("p3")).alias("stage_points")) \
        .orderBy("identity")


def ip_int(col):
    o = F.split(col, r"\.")
    return o[0].cast("long") * 16777216 + o[1].cast("long") * 65536 + o[2].cast("long") * 256 + o[3].cast("long")


def sweep(sv, asn, start, end):
    """Eight rules from Modules 1, 2, 3 and 9 over [start, end). One contribution per host, rule and day. Prevalence is computed over the same
    window, so the 91-day lake and the 7-day Splunk slice can disagree: that difference is the point of the exercise."""
    rx = CONF["sweep_rx"]
    pts = {r[0]: r[2] for r in CONF["sweep_rules"]}
    src = {r[0]: r[1] for r in CONF["sweep_rules"]}
    inw = lambda df: df.where((F.col("t") >= start) & (F.col("t") < end))  # noqa: E731
    pr = inw(sv["silver_process"])
    parts = []
    edr_cond = {
        "M1-SD1": (F.lower("FileName") == "powershell.exe") & F.col("ProcessCommandLine").rlike(rx["M1-SD1"]) & (F.lower("InitiatingProcessFileName") != "ccmexec.exe"),
        "M1-SD2": F.col("ProcessCommandLine").rlike(rx["M1-SD2"]),
        "M2-AK-DISC": F.col("ProcessCommandLine").rlike(rx["M2-AK-DISC"]),
        "M2-AK-RMM": F.col("ProcessCommandLine").rlike(rx["M2-AK-RMM"]),
        "M2-AK-EXFIL": F.col("ProcessCommandLine").rlike(rx["M2-AK-EXFIL"]),
    }
    for rule, cond in edr_cond.items():
        parts.append(pr.where(cond).select("host", "day", "t", F.lit(rule).alias("rule"), F.substring("ProcessCommandLine", 1, 120).alias("evidence")))
    lg = inw(sv["silver_logon"]).where(F.col("RemoteIP").rlike(r"^\d+\.\d+\.\d+\.\d+$")).withColumn("ipn", ip_int(F.col("RemoteIP")))
    risky = asn.where("risky = 1")
    lg = lg.join(risky, (F.col("ipn") >= F.col("start_int")) & (F.col("ipn") <= F.col("end_int")))
    parts.append(lg.select("host", "day", "t", F.lit("M3-RISKY-LOGON").alias("rule"),
                           F.concat_ws(" ", "LogonType", "AccountName", "RemoteIP", "asn_type").alias("evidence")))
    px = inw(sv["silver_proxy"]).where(F.col("host").isNotNull())
    prev = px.groupBy("domain").agg(F.countDistinct("host").alias("prev"))
    bd = px.groupBy("host", "domain", "day").agg(F.count("*").alias("n"), F.min("t").alias("t")).join(prev, "domain") \
        .where((F.col("n") >= CONF["bcn_day"]["min_requests"]) & (F.col("prev") <= CONF["bcn_day"]["max_hosts"]))
    parts.append(bd.select("host", "day", "t", F.lit("M9-BCN-DAY").alias("rule"),
                           F.concat_ws(" ", "domain", F.concat(F.col("n").cast("string"), F.lit(" requests")), F.concat(F.lit("hosts="), F.col("prev"))).alias("evidence")))
    dn = inw(sv["silver_dns"]).where(F.col("host").isNotNull() & (F.col("rcode_name") == "NOERROR"))
    qh = dn.groupBy("query").agg(F.countDistinct("host").alias("qhosts"))
    first = dn.groupBy("host", "query", "sld").agg(F.min("t").alias("t")).join(qh, "query") \
        .where((F.col("qhosts") <= CONF["dns_new"]["max_hosts"]) & (F.length("sld") >= CONF["dns_new"]["min_label_len"])).withColumn("day", day_col("t"))
    parts.append(first.select("host", "day", "t", F.lit("M9-DNS-NEW").alias("rule"), F.col("query").alias("evidence")))
    u = parts[0]
    for p in parts[1:]:
        u = u.unionByName(p)
    w = Window.partitionBy("host", "rule", "day").orderBy("t", "evidence")
    c = u.withColumn("rn", F.row_number().over(w)).where("rn = 1").drop("rn")
    pmap = F.create_map(*[x for k, v in pts.items() for x in (F.lit(k), F.lit(v))])
    smap = F.create_map(*[x for k, v in src.items() for x in (F.lit(k), F.lit(v))])
    c = c.withColumn("points", pmap[F.col("rule")]).withColumn("source", smap[F.col("rule")]) \
        .withColumn("time", F.date_format(F.timestamp_seconds(F.floor("t")), "yyyy-MM-dd'T'HH:mm:ss'Z'"))
    return c.select("host", "day", "time", "rule", "source", "points", "evidence").orderBy("host", "day", "rule")


def sweep_summary(contrib):
    cfg = CONF["campaign"]
    daily = contrib.groupBy("host", "day").agg(F.sum("points").alias("day_score"), F.countDistinct("rule").alias("day_rules"))
    ent = contrib.groupBy("host").agg(F.sum("points").alias("total"), F.countDistinct("rule").alias("rules"), F.countDistinct("source").alias("sources"),
                                      F.countDistinct("day").alias("active_days"), F.min("day").alias("first_day"), F.max("day").alias("last_day"),
                                      F.concat_ws("|", F.array_sort(F.collect_set("rule"))).alias("rule_list"))
    mx = daily.groupBy("host").agg(F.max("day_score").alias("max_day"), F.sum((F.col("day_score") >= CONF["notable_day"]).cast("int")).alias("notable_days"))
    e = ent.join(mx, "host").withColumn("campaign", ((F.col("total") >= cfg["min_total"]) & (F.col("rules") >= cfg["min_rules"]) &
                                                     (F.col("sources") >= cfg["min_sources"])).cast("int"))
    return daily.orderBy("host", "day"), e.orderBy(F.desc("total"), "host")


def risk_events(spark, triage_pub, beacon_pub, campaign_pub, job_run_id):
    """Rows for the Splunk risk index (publish.risk_rows layout from Module 8): one per triage alert at or above the threshold, one per tuned beacon
    pair flagged by at least two methods, one per campaign entity."""
    from atde_dbx import publish as P
    det = CONF["publish"]["detection_id"]
    u = triage_pub.unionByName(beacon_pub).unionByName(campaign_pub)
    return P.risk_rows(u, det, job_run_id)
