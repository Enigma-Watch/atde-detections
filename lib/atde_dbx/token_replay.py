"""ATDE-DET-0004 token replay (Module 4 detection, Module 8 Part B).

One parameter set (conf/atde_m8.json, token_replay.score) drives three renderings of the same scoring function:
  spark_expr()  Spark SQL expressions used by the PySpark job and by sql/token_replay_v3.sql
  spl_eval()    the SPL eval expressions deployed to Splunk (macro m8_tr_score), generated, never hand-edited
  python reference in the build toolchain (engine_m8.py)
v2 is the Module 4 v2 transition score (travel 0 to 40, 0 below 150 km, linear in speed from 500 to 2000 km/h; ASN change 15; risky ASN 20;
fingerprint change 20; cap 100; alert >= 50). v3 replaces the travel term: subtract both geolocation accuracy radii from the distance, compute the
minimum feasible travel time (road at 80 km/h or a flight at 800 km/h plus 2 hours of airport time, whichever is faster) and score
40 * clamp(log10(minimum time / observed time)): 0 when the move is feasible, 40 when it would need ten times the observed time.
"""
import json
import os

from pyspark.sql import functions as F
from pyspark.sql import Window

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
CONF = json.load(open(os.path.join(REPO, "conf", "atde_m8.json")))["token_replay"]
S = CONF["score"]
RISKY = CONF["risky"]


def spark_expr(s=S):
    """Spark SQL expressions over km, dt_s, acc_prev, acc, asn, prev_asn, asn_type, fp, prev_fp."""
    e = {}
    e["kmh"] = "km * 3600 / greatest(dt_s, 1)"
    e["travel_v2"] = (f"CASE WHEN km < {s['v2_min_km']} THEN 0D ELSE {s['w_travel']} * least(1D, greatest(0D, "
                      f"(km * 3600 / greatest(dt_s, 1) - {s['v2_kmh_floor']}) / {s['v2_kmh_span']})) END")
    e["d_eff_km"] = "round(greatest(0D, km - acc_prev - acc), 1)"
    e["t_req_s"] = (f"CASE WHEN d_eff_km <= 0 THEN 0D ELSE least(d_eff_km / {s['road_kmh']} * 3600, "
                    f"{s['air_overhead_s']} + d_eff_km / {s['air_kmh']} * 3600) END")
    e["ratio"] = f"t_req_s / greatest(dt_s, {s['dt_floor_s']})"
    e["travel_v3"] = f"CASE WHEN d_eff_km <= 0 THEN 0D ELSE {s['w_travel']} * least(1D, greatest(0D, log10(ratio))) END"
    risky = ", ".join(f"'{r}'" for r in RISKY)
    e["rest"] = (f"(CASE WHEN asn != prev_asn THEN {s['w_asn']} ELSE 0 END) + (CASE WHEN asn_type IN ({risky}) THEN {s['w_risky']} ELSE 0 END)"
                 f" + (CASE WHEN fp != prev_fp THEN {s['w_fp']} ELSE 0 END)")
    return e


def spl_eval(s=S):
    """The same function as SPL eval statements (deployed as the m8_tr_score macro). Generated from conf/atde_m8.json."""
    risky = ", ".join(f'"{r}"' for r in RISKY)
    return "\n".join([
        f"| eval kmh=km*3600/max(dt_s, 1)",
        f"| eval travel_v2=if(km<{s['v2_min_km']}, 0, {s['w_travel']}*min(1, max(0, (kmh-{s['v2_kmh_floor']})/{s['v2_kmh_span']})))",
        f"| eval d_eff_km=round(max(0, km-acc_prev-acc), 1)",
        f"| eval t_req_s=if(d_eff_km<=0, 0, min(d_eff_km/{s['road_kmh']}*3600, {s['air_overhead_s']}+d_eff_km/{s['air_kmh']}*3600))",
        f"| eval ratio=t_req_s/max(dt_s, {s['dt_floor_s']})",
        f"| eval travel_v3=if(d_eff_km<=0, 0, {s['w_travel']}*min(1, max(0, log(ratio, 10))))",
        f"| eval _rest=if(asn!=prev_asn, {s['w_asn']}, 0)+if(in(asn_type, {risky}), {s['w_risky']}, 0)+if(fp!=prev_fp, {s['w_fp']}, 0)",
        f"| eval score_v2=round(min({s['cap']}, travel_v2+_rest), 1), score_v3=round(min({s['cap']}, travel_v3+_rest), 1)",
        f"| eval km=round(km, 1), kmh=round(kmh, 1), travel_v2=round(travel_v2, 1), travel_v3=round(travel_v3, 1), t_req_s=round(t_req_s), ratio=round(ratio, 2)",
    ])


def haversine_km():
    return ("2 * 6371 * asin(sqrt(pow(sin((lat - lat_prev) * pi() / 180 / 2), 2) + cos(lat_prev * pi() / 180) * cos(lat * pi() / 180) "
            "* pow(sin((lon - lon_prev) * pi() / 180 / 2), 2)))")


def transitions(signin, geo, corp, baseline, det_start, det_end):
    """Session transitions in the detection window with suppression and both scores. signin from silver_signin(); geo with ip_start/ip_end."""
    g = geo.select("ip_start", "ip_end", F.col("asn").cast("long").alias("asn"), "asn_type", "city", F.col("lat").cast("double").alias("lat"),
                   F.col("lon").cast("double").alias("lon"), F.col("accuracy_km").cast("double").alias("acc"))
    s = signin.where((F.col("t") >= det_start) & (F.col("t") < det_end))
    s = s.join(F.broadcast(g), (s.ip_long >= g.ip_start) & (s.ip_long <= g.ip_end), "left").drop("ip_start", "ip_end")
    w = Window.partitionBy("idp", "session_key").orderBy("t", "event_id")
    for c in ("ip", "t", "fp", "asn", "asn_type", "city", "lat", "lon", "acc"):
        s = s.withColumn(f"{c}_prev" if c not in ("ip", "t", "fp", "asn", "asn_type", "city") else f"prev_{c}", F.lag(c).over(w))
    tr = s.where(F.col("prev_ip").isNotNull() & (F.col("ip") != F.col("prev_ip")))
    tr = tr.withColumn("dt_s", F.col("t") - F.col("prev_t")).withColumn("km", F.round(F.expr(haversine_km()), 1))
    e = spark_expr()
    for c in ("kmh", "travel_v2", "d_eff_km", "t_req_s", "ratio", "travel_v3"):
        tr = tr.withColumn(c, F.expr(e[c]))
    tr = tr.withColumn("rest", F.expr(e["rest"]))
    tr = tr.withColumn("score_v2", F.round(F.least(F.lit(float(S["cap"])), F.col("travel_v2") + F.col("rest")), 1))
    tr = tr.withColumn("score_v3", F.round(F.least(F.lit(float(S["cap"])), F.col("travel_v3") + F.col("rest")), 1))
    tr = tr.join(F.broadcast(corp.select("ip", F.col("kind").alias("corp_kind"))), "ip", "left")
    bl = baseline.select("user", F.col("asn").cast("long").alias("asn"), F.lit(1).alias("_seen"))
    tr = tr.join(F.broadcast(bl), ["user", "asn"], "left")
    tr = tr.withColumn("suppressed_by", F.when(F.col("corp_kind").isNotNull(), "corp_egress")
                       .when((F.col("asn_type") == "mobile") & (F.col("prev_asn_type") == "mobile"), "mobile_churn")
                       .when(F.col("_seen").isNotNull() & (F.col("fp") == F.col("prev_fp")), "egress_return").otherwise(""))
    tr = tr.withColumn("alert_v2", F.when((F.col("suppressed_by") == "") & (F.col("score_v2") >= S["alert"]), 1).otherwise(0))
    tr = tr.withColumn("alert_v3", F.when((F.col("suppressed_by") == "") & (F.col("score_v3") >= S["alert"]), 1).otherwise(0))
    tr = tr.withColumn("fp_change", F.when(F.col("fp") != F.col("prev_fp"), 1).otherwise(0))
    tr = tr.withColumn("tr_id", F.concat_ws(":", "idp", "session_key", F.date_format(F.timestamp_seconds("t"), "yyyyMMdd'T'HHmmss'Z'")))
    return tr


def user_asn_baseline(signin, geo, base_start, base_end):
    g = geo.select("ip_start", "ip_end", F.col("asn").cast("long").alias("asn"), "asn_type")
    s = signin.where((F.col("t") >= base_start) & (F.col("t") < base_end))
    s = s.join(F.broadcast(g), (s.ip_long >= g.ip_start) & (s.ip_long <= g.ip_end), "left")
    return s.groupBy("user", "asn").agg(F.min("asn_type").alias("asn_type"), F.count(F.lit(1)).alias("signins"), F.min("t").alias("first_seen"),
                                        F.max("t").alias("last_seen"))


def formatted(tr):
    f1 = lambda c: F.format_string("%.1f", F.round(F.col(c), 1)).alias(c)
    return tr.orderBy("t", "idp", "user", "tr_id").select(
        "tr_id", F.date_format(F.timestamp_seconds("t"), "yyyy-MM-dd'T'HH:mm:ss'Z'").alias("time"), "idp", "user", "prev_ip", "ip", "prev_city", "city",
        "asn_type", f1("km"), "dt_s", f1("kmh"), "fp_change", "suppressed_by", f1("travel_v2"), f1("score_v2"), f1("d_eff_km"),
        F.round("t_req_s").cast("long").alias("t_req_s"), F.format_string("%.2f", F.round("ratio", 2)).alias("ratio"), f1("travel_v3"), f1("score_v3"),
        "alert_v2", "alert_v3")
