"""ATDE-M4-TR token replay (Module 4 v1.1 M4-SPL-04, v2 tuned) on Databricks, and the Module 8 v3 travel term.

Ports, with the Splunk macro each line comes from:
  silver()       m4_normalize + m4_edr_classify (Entra ID signIn and Okta System Log in one schema, device fingerprint, EDR state)
  transitions()  m4_transitions(session_key,1): previous event in the session, distance, speed, the v2 score, the three suppressions
  v3             the travel term only: 40 x clamp(log10(minimum feasible time / observed time)) after subtracting both geolocation accuracy
                 radii (m8_accuracy_by_type); ASN change, risky ASN, fingerprint change, EDR corroboration, cap and suppression unchanged.
One parameter set (conf/atde_m8.json token_replay.score) drives the Spark expressions and the generated SPL (spl_eval_v3()).
"""
import json
import os

from pyspark.sql import functions as F
from pyspark.sql import Window

from .silver import cidr_table, ip_long

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONF = json.load(open(os.path.join(REPO, "conf", "atde_m8.json")))["token_replay"]
S = CONF["score"]
W = dict(w_travel=40, w_asn_change=15, w_risky_asn=20, w_fingerprint=20, w_edr_unknown_device=35, w_edr_os_mismatch=30, w_edr_os_match=10, w_cap=100)
P = dict(min_dt=60, geo_floor_km=150, v_low=500, v_high=2000, replay_min=50)
LOOKUPS = ["geo_reference", "corp_egress", "mde_device_inventory", "cs_host_inventory", "user_edr_os", "user_network_baseline", "accuracy_by_type"]
J = F.get_json_object


def lookups(spark, root):
    out = {}
    for k in LOOKUPS:
        fn = {"accuracy_by_type": "m8_accuracy_by_type.csv", "geo_reference": "m8_geo_reference.csv"}.get(k, f"m4_{k}.csv")
        fn = os.path.join(root, fn)
        df = spark.read.option("header", True).csv(fn)
        out[k] = cidr_table(df) if k in ("geo_reference", "corp_egress") else df
    return out


def land(spark, files):
    """files: list of (path, sourcetype). Event time in ms from createdDateTime (Entra) or published (Okta), %Y-%m-%dT%H:%M:%S.%3NZ."""
    out = None
    for path, st in files:
        df = spark.read.text(path).withColumnRenamed("value", "raw").withColumn("sourcetype", F.lit(st))
        out = df if out is None else out.unionByName(df)
    ts = F.coalesce(J("raw", "$.createdDateTime"), J("raw", "$.published"))
    return out.withColumn("t_ms", F.expr("unix_millis(to_timestamp(translate(substr(coalesce(get_json_object(raw, '$.createdDateTime'), "
                                         "get_json_object(raw, '$.published')), 1, 23), 'T', ' ')))")).withColumn("ts", ts)


def _nz(c):
    return F.when(F.length(c) > 0, c)


def silver(bronze, lk):
    okta = F.col("sourcetype").endswith("okta:system")
    r = F.col("raw")
    s = bronze.select(
        "t_ms", "sourcetype", F.when(okta, "okta").otherwise("entra").alias("platform"),
        J(r, "$.eventType").alias("ok_et"), J(r, "$.outcome.result").alias("ok_res"), J(r, "$.status.errorCode").alias("errorCode"),
        F.lower(F.coalesce(F.when(okta, J(r, "$.actor.alternateId")), J(r, "$.userPrincipalName"))).alias("user"),
        F.when(okta, J(r, "$.client.ipAddress")).otherwise(J(r, "$.ipAddress")).alias("src_ip"),
        F.when(okta, J(r, "$.securityContext.asNumber")).otherwise(J(r, "$.autonomousSystemNumber")).alias("src_asn"),
        J(r, "$.authenticationContext.rootSessionId").alias("ok_root"), J(r, "$.authenticationContext.externalSessionId").alias("ok_ext"),
        J(r, "$.sessionId").alias("sessionId"), J(r, "$.device.id").alias("ok_dev_id"), J(r, "$.device.name").alias("ok_dev_name"),
        J(r, "$.device.os_platform").alias("ok_dev_os"), J(r, "$.client.userAgent.os").alias("ok_ua_os"), J(r, "$.client.userAgent.browser").alias("ok_ua_br"),
        J(r, "$.debugContext.debugData.dtHash").alias("dt_hash0"), J(r, "$.deviceDetail.deviceId").alias("e_dev_id"),
        J(r, "$.deviceDetail.displayName").alias("e_dev_name"), J(r, "$.deviceDetail.operatingSystem").alias("e_os"), J(r, "$.deviceDetail.browser").alias("e_br"))
    s = s.withColumn("outcome", F.when(okta, F.when(F.col("ok_res") == "SUCCESS", "success").otherwise("failure"))
                     .otherwise(F.when(F.col("errorCode").cast("int") == 0, "success").otherwise("failure")))
    s = s.withColumn("session_key", F.when(okta, F.concat(F.lit("okta:"), F.coalesce("ok_root", "ok_ext")))
                     .otherwise(F.when(F.length("sessionId") > 0, F.concat(F.lit("entra:"), "sessionId"))))
    s = s.withColumn("device_id", F.when(okta, F.col("ok_dev_id")).otherwise(_nz(F.col("e_dev_id"))))
    s = s.withColumn("device_short", F.lower(F.when(okta, F.col("ok_dev_name")).otherwise(F.when(F.col("device_id").isNotNull(), F.col("e_dev_name")))))
    os_ = F.when(okta, F.coalesce("ok_dev_os", "ok_ua_os")).otherwise(F.col("e_os"))
    br = F.when(okta, F.col("ok_ua_br")).otherwise(F.col("e_br"))
    s = s.withColumn("os_family", F.when(os_.rlike("(?i)windows"), "windows").when(os_.rlike("(?i)^mac"), "macos").when(os_.rlike("(?i)mac os"), "macos")
                     .when(os_.rlike("(?i)^ios"), "ios").when(os_.rlike("(?i)android"), "android").otherwise("unknown"))
    s = s.withColumn("browser", F.when(br.rlike("(?i)edge"), "edge").when(br.rlike("(?i)chrome"), "chrome").when(br.rlike("(?i)safari"), "safari")
                     .when(br.isNull() | (br == ""), "unknown").otherwise(F.lower(br)))
    s = s.withColumn("dt_hash", F.when(okta, F.col("dt_hash0")))
    s = s.withColumn("fingerprint", F.concat_ws("/", "os_family", "browser", F.coalesce("dt_hash", F.lit("-"))))
    s = s.withColumn("is_signin", F.when((F.col("outcome") == "success") & ((F.col("platform") == "entra") | F.col("ok_et").isin(
        "user.session.start", "user.authentication.sso", "user.authentication.auth_via_mfa")), 1).otherwise(0))
    s = s.withColumn("ip_long", ip_long(F.col("src_ip")))
    g = lk["geo_reference"].select("ip_start", "ip_end", "asn_type", F.col("asn_risky").cast("int").alias("asn_risky0"), "geo_city",
                                   F.col("geo_lat").cast("double").alias("geo_lat"), F.col("geo_lon").cast("double").alias("geo_lon"))
    s = s.join(F.broadcast(g), (s.ip_long >= g.ip_start) & (s.ip_long <= g.ip_end), "left").drop("ip_start", "ip_end")
    e = lk["corp_egress"].select(F.col("ip_start").alias("e_s"), F.col("ip_end").alias("e_e"), F.when(F.col("status") == "active", F.col("egress_id")).alias("egress_id"))
    s = s.join(F.broadcast(e), (s.ip_long >= e.e_s) & (s.ip_long <= e.e_e), "left").drop("e_s", "e_e")
    s = s.withColumn("asn_risky", F.coalesce("asn_risky0", F.lit(0)))
    a = lk["accuracy_by_type"].select("asn_type", F.col("accuracy_km").cast("double").alias("acc"))
    s = s.join(F.broadcast(a), "asn_type", "left")
    # m4_edr_classify
    mde, cs = lk["mde_device_inventory"], lk["cs_host_inventory"]
    s = s.join(F.broadcast(mde.select(F.col("AadDeviceId").alias("device_id"), F.lit(1).alias("_m1")).dropDuplicates(["device_id"])), "device_id", "left")
    s = s.join(F.broadcast(mde.select(F.col("DeviceShortName").alias("device_short"), F.lit(1).alias("_m2")).dropDuplicates(["device_short"])), "device_short", "left")
    s = s.join(F.broadcast(cs.select(F.col("hostname_short").alias("device_short"), F.lit(1).alias("_c1")).dropDuplicates(["device_short"])), "device_short", "left")
    s = s.join(F.broadcast(lk["user_edr_os"].select("user", "edr_os_families")), "user", "left")
    known = F.col("_m1").isNotNull() | F.col("_m2").isNotNull() | F.col("_c1").isNotNull()
    osm = F.array_contains(F.split(F.coalesce("edr_os_families", F.lit("")), ";"), F.col("os_family"))
    s = s.withColumn("edr_state", F.when(F.col("device_id").isNotNull() & known, "edr_known")
                     .when(F.col("device_id").isNotNull() & F.col("os_family").isin("ios", "android"), "mobile_out_of_scope")
                     .when(F.col("device_id").isNotNull(), "edr_unknown_device").when(F.col("os_family") == "unknown", "no_device_os_unknown")
                     .when(osm, "no_device_os_match").otherwise("no_device_os_mismatch"))
    s = s.withColumn("edr_pts", F.when(F.col("edr_state") == "edr_unknown_device", W["w_edr_unknown_device"])
                     .when(F.col("edr_state") == "no_device_os_mismatch", W["w_edr_os_mismatch"])
                     .when(F.col("edr_state").isin("no_device_os_match", "no_device_os_unknown"), W["w_edr_os_match"]).otherwise(0))
    return s.drop("_m1", "_m2", "_c1")


def v3_travel(km, dt_s, acc_prev, acc):
    """Module 8 v3 travel points (Spark Column), same parameters as spl_eval_v3()."""
    d = F.round(F.greatest(F.lit(0.0), km - F.coalesce(acc_prev, F.lit(50.0)) - F.coalesce(acc, F.lit(50.0))), 1)
    treq = F.when(d <= 0, F.lit(0.0)).otherwise(F.least(d / S["road_kmh"] * 3600, S["air_overhead_s"] + d / S["air_kmh"] * 3600))
    ratio = treq / F.greatest(dt_s, F.lit(float(S["dt_floor_s"])))
    pts = F.when(d <= 0, F.lit(0.0)).otherwise(S["w_travel"] * F.least(F.lit(1.0), F.greatest(F.lit(0.0), F.log10(ratio))))
    return d, treq, ratio, F.round(pts)


def transitions(silver_df, baseline, start_s, end_s):
    """m4_transitions(session_key,1) over the sign-ins of [start_s, end_s), plus the v3 travel term and score."""
    s = silver_df.where((F.col("t_ms") >= start_s * 1000) & (F.col("t_ms") < end_s * 1000) & (F.col("is_signin") == 1) & F.col("session_key").isNotNull())
    w = Window.partitionBy("session_key").orderBy("t_ms")
    for c, p in (("t_ms", "p_t"), ("src_ip", "p_ip"), ("src_asn", "p_asn"), ("geo_lat", "p_lat"), ("geo_lon", "p_lon"), ("geo_city", "p_city"),
                 ("asn_type", "p_asn_type"), ("fingerprint", "p_fp"), ("device_id", "p_dev"), ("egress_id", "p_egress"), ("acc", "p_acc")):
        s = s.withColumn(p, F.lag(c).over(w))
    t = s.where(F.col("p_ip").isNotNull() & (F.col("src_ip") != F.col("p_ip")))
    hv = ("2 * 6371 * asin(sqrt(pow(sin((geo_lat - p_lat) * (pi() / 180) / 2), 2) + cos(p_lat * (pi() / 180)) * cos(geo_lat * (pi() / 180)) "
          "* pow(sin((geo_lon - p_lon) * (pi() / 180) / 2), 2)))")
    t = t.withColumn("km", F.round(F.expr(hv), 1)).withColumn("dt_s", F.greatest((F.col("t_ms") - F.col("p_t")) / 1000.0, F.lit(float(P["min_dt"]))))
    t = t.withColumn("kmh", F.round(F.col("km") / (F.col("dt_s") / 3600), 1))
    t = t.withColumn("travel_risk", F.when(F.col("km") < P["geo_floor_km"], F.lit(0.0)).otherwise(
        F.least(F.lit(1.0), F.greatest(F.lit(0.0), (F.col("kmh") - P["v_low"]) / (P["v_high"] - P["v_low"])))))
    t = t.withColumn("travel_pts", F.round(W["w_travel"] * F.col("travel_risk")).cast("int"))
    t = t.withColumn("asn_changed", F.when(F.col("src_asn") != F.col("p_asn"), 1).otherwise(0))
    t = t.withColumn("fp_changed", F.when(F.col("fingerprint") != F.col("p_fp"), 1).otherwise(0))
    rest = W["w_asn_change"] * F.col("asn_changed") + W["w_risky_asn"] * F.col("asn_risky") + W["w_fingerprint"] * F.col("fp_changed") + F.col("edr_pts")
    t = t.withColumn("score_raw", F.least(F.lit(W["w_cap"]), F.col("travel_pts") + rest))
    b = baseline.select(F.col("baseline_key").alias("_bk"), F.col("seen_count").alias("_b_seen"))
    t = t.withColumn("_bk", F.concat_ws("|", "user", "src_asn")).join(F.broadcast(b), "_bk", "left")
    same_dev = F.col("device_id").isNotNull() & (F.col("device_id") == F.col("p_dev"))
    t = t.withColumn("suppression", F.when(F.col("egress_id").isNotNull(), "corp_egress")
                     .when(F.col("p_egress").isNotNull() & F.col("_b_seen").isNotNull() & same_dev, "egress_return")
                     .when((F.col("asn_type") == "mobile") & (F.col("src_asn") == F.col("p_asn")) & same_dev, "mobile_churn"))
    t = t.withColumn("score", F.when(F.col("suppression").isNotNull(), 0).otherwise(F.col("score_raw")))
    d, treq, ratio, pts3 = v3_travel(F.col("km"), F.col("dt_s"), F.col("p_acc"), F.col("acc"))
    t = t.withColumn("d_eff_km", d).withColumn("t_req_s", F.round(treq)).withColumn("ratio", F.round(ratio, 2)).withColumn("travel_pts_v3", pts3.cast("int"))
    t = t.withColumn("score_raw_v3", F.least(F.lit(W["w_cap"]), F.col("travel_pts_v3") + rest))
    t = t.withColumn("score_v3", F.when(F.col("suppression").isNotNull(), 0).otherwise(F.col("score_raw_v3")))
    return t


def formatted(t):
    return t.orderBy("user", "t_ms").select(
        F.date_format(F.timestamp_millis("t_ms"), "yyyy-MM-dd'T'HH:mm:ss'Z'").alias("time"), F.col("user").alias("identity"), "session_key",
        F.col("p_ip").alias("prev_ip"), "src_ip", F.col("p_city").alias("prev_city"), "geo_city", F.format_string("%.1f", "km").alias("km"),
        F.format_string("%.1f", "kmh").alias("kmh"), F.round("travel_risk", 4).alias("travel_risk"), "travel_pts", "asn_changed", "asn_risky", "fp_changed", "edr_state", "edr_pts", "score_raw",
        F.coalesce("suppression", F.lit("")).alias("suppression"), "score", F.format_string("%.1f", "d_eff_km").alias("d_eff_km"),
        F.col("t_req_s").cast("long").alias("t_req_s"), F.format_string("%.2f", "ratio").alias("ratio"), "travel_pts_v3", "score_raw_v3", "score_v3")


def spl_eval_v3(s=S):
    """SPL that adds the v3 travel term and score after m4_transitions (macro m8_tr_v3), generated from conf/atde_m8.json."""
    return " ".join([
        "lookup m8_accuracy_by_type asn_type OUTPUT accuracy_km AS _acc",
        "| lookup m8_accuracy_by_type asn_type AS p_asn_type OUTPUT accuracy_km AS _p_acc",
        "| eval d_eff_km=round(max(0, km-coalesce(_p_acc, 50)-coalesce(_acc, 50)), 1)",
        f"| eval t_req_s=if(d_eff_km<=0, 0, min(d_eff_km/{s['road_kmh']}*3600, {s['air_overhead_s']}+d_eff_km/{s['air_kmh']}*3600))",
        f"| eval ratio=t_req_s/max(dt_s, {s['dt_floor_s']})",
        f"| eval travel_pts_v3=if(d_eff_km<=0, 0, round(w_travel*min(1, max(0, log(ratio, 10)))))",
        "| eval score_raw_v3=min(w_cap, travel_pts_v3+w_asn_change*asn_changed+w_risky_asn*asn_risky+w_fingerprint*fp_changed+edr_pts)",
        "| eval score_v3=if(isnotnull(suppression), 0, score_raw_v3), t_req_s=round(t_req_s), ratio=round(ratio, 2)",
        "| fields - _acc _p_acc"])
