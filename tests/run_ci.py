"""CI for the ATDE detection repository. No test framework needed: every test is a function that raises on failure.

    ATDE_TEST_DATA=<dir with raw/ and lookups/> python3 tests/run_ci.py [static|unit|regression ...]

static      detection.yml schema, SQL statements parse in Spark, generated SPL equals the deployed macro text, no em dashes, no secrets
unit        token replay scoring on hand-computed cases; publish contract; diff helper
regression  full pipeline on the lab dataset (local Spark + Delta) against tests/golden (Splunk-layout CSV), cell for cell
"""
import json
import os
import re
import sys
import time
import traceback

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(REPO, "lib"))
sys.path.insert(0, os.path.join(REPO, "tools"))
sys.path.insert(0, os.path.join(REPO, "tests"))
RESULTS = []


def test(group):
    def deco(f):
        f.group = group
        return f
    return deco


_SPARK = {}


def spark():
    if "s" not in _SPARK:
        from run_pipeline import spark_session
        _SPARK["s"] = spark_session()
    return _SPARK["s"]


# ------------------------------------------------------------------ static
@test("static")
def detection_metadata():
    import yaml
    req = {"id", "title", "version", "status", "owner", "mitre_attack", "data_sources", "databricks", "placement", "tests"}
    for d in sorted(os.listdir(os.path.join(REPO, "detections"))):
        y = yaml.safe_load(open(os.path.join(REPO, "detections", d, "detection.yml")))
        missing = req - set(y)
        assert not missing, f"{d}: missing {missing}"
        assert d.startswith(y["id"]), f"{d}: folder does not start with id {y['id']}"
        assert re.match(r"^\d+\.\d+\.\d+$", y["version"]), f"{d}: version {y['version']}"
        for f in y["databricks"].get("sql", []):
            assert os.path.exists(os.path.join(REPO, f)), f"{d}: {f} missing"


@test("static")
def sql_parses():
    from atde_dbx import lotl
    s = spark()
    n = 0
    for f in ("lotl_baselines.sql", "lotl_composite.sql"):
        for stmt in lotl.sql_statements(os.path.join(REPO, "sql", f)):
            body = re.sub(r"^CREATE OR REPLACE TEMP VIEW \w+ AS\s*", "", stmt, flags=re.S)
            s._jsparkSession.sessionState().sqlParser().parsePlan(body)
            n += 1
    assert n >= 20, n


@test("static")
def generated_spl_is_deployed():
    from atde_dbx.token_replay import spl_eval
    want = spl_eval()[2:].replace("\n| ", " \\\n| ")
    deployed = os.environ.get("ATDE_DEPLOYED_MACROS")
    if not deployed:
        return "skipped: ATDE_DEPLOYED_MACROS not set"
    text = open(deployed, encoding="utf-8").read()
    m = re.search(r"^\[m8_tr_score\]\ndefinition = (.*?)\ndescription", text, re.S | re.M)
    assert m and m.group(1) == want, "macro m8_tr_score differs from spl_eval(): regenerate, do not hand-edit"


@test("static")
def hygiene():
    bad = []
    for root, _, files in os.walk(REPO):
        if "/.git" in root:
            continue
        for f in files:
            if f.endswith((".py", ".sql", ".yml", ".json", ".md")):
                t = open(os.path.join(root, f), encoding="utf-8").read()
                if chr(0x2014) in t or chr(0x2013) in t:
                    bad.append(f"{f}: em or en dash")
                if re.search(r"(?i)(hec_token|password|secret)\s*[:=]\s*['\"][A-Za-z0-9-]{12,}", t):
                    bad.append(f"{f}: possible secret")
    assert not bad, bad


# ------------------------------------------------------------------ unit
@test("unit")
def token_replay_cases():
    """Hand-computed transitions: travel v2 cliff, v3 feasibility, accuracy radius, cap."""
    from atde_dbx import token_replay as T
    from pyspark.sql import functions as F
    rows = [  # km, dt_s, acc_prev, acc, asn, prev_asn, asn_type, fp, prev_fp, expected v2, expected v3
        (210.1, 900, 25.0, 25.0, 2, 1, "residential_proxy", "a", "a", 44.1, 71.1),   # T2: below v2 line, v3 catches
        (1310.3, 1815, 100.0, 1500.0, 2, 1, "inflight", "a", "a", 55.0, 15.0),      # B3: in-flight radius removes the distance
        (6808.2, 1248, 25.0, 50.0, 2, 1, "hosting", "a", "b", 95.0, 95.0),           # T1
        (79.2, 5677, 25.0, 25.0, 2, 1, "hospitality", "a", "a", 15.0, 15.0),          # B1 feasible drive
        (14225.2, 10, 25.0, 50.0, 2, 1, "hosting", "a", "b", 95.0, 95.0),            # cap path: 40 + 15 + 20 + 20
    ]
    s = spark()
    df = s.createDataFrame(rows, "km double, dt_s long, acc_prev double, acc double, asn long, prev_asn long, asn_type string, fp string, prev_fp string, e2 double, e3 double")
    e = T.spark_expr()
    for c in ("kmh", "travel_v2", "d_eff_km", "t_req_s", "ratio", "travel_v3"):
        df = df.withColumn(c, F.expr(e[c]))
    df = df.withColumn("rest", F.expr(e["rest"]))
    df = df.withColumn("v2", F.round(F.least(F.lit(100.0), F.col("travel_v2") + F.col("rest")), 1))
    df = df.withColumn("v3", F.round(F.least(F.lit(100.0), F.col("travel_v3") + F.col("rest")), 1))
    bad = [(r.km, r.v2, r.e2, r.v3, r.e3) for r in df.collect() if r.v2 != r.e2 or r.v3 != r.e3]
    assert not bad, bad


@test("unit")
def publish_contract():
    from atde_dbx import publish as P
    ok = P.to_ndjson([dict(event_time=1, time="t", risk_id="r", detection_id="d", contributor="c", risk_object="o", risk_object_type="user",
                           risk_score=70.0, threat_object="x", mitre_attack="m", hit_id="h", source_system="databricks", job_run_id="j")])
    assert json.loads(ok[0])["risk_score"] == 70 and isinstance(json.loads(ok[0])["risk_score"], int)
    try:
        P.to_ndjson([dict(event_time=None, time=None, risk_id="r", detection_id="d", contributor="c", risk_object="o", risk_object_type="user",
                          risk_score=70.0, threat_object="x", mitre_attack="m", hit_id="h", source_system="databricks", job_run_id="j")])
    except ValueError:
        return
    raise AssertionError("a risk event without event_time was published")


@test("unit")
def diff_helper():
    from atde_dbx import diff as D
    rows = D.diff_rows([dict(k="1", v="70"), dict(k="2", v="5")], [dict(k="1", v="70.0"), dict(k="3", v="5")], ["k"])
    assert [r["status"] for r in rows] == ["match", "only_left", "only_right"], rows


# ------------------------------------------------------------------ regression
@test("regression")
def golden_output():
    from atde_dbx import silver as S, lotl as L, token_replay as T, diff as D
    from atde_dbx.io import Lake
    from run_pipeline import write_csv
    data = os.environ.get("ATDE_TEST_DATA")
    assert data, "set ATDE_TEST_DATA"
    conf = json.load(open(os.path.join(REPO, "conf", "atde_m8.json")))
    s = spark()
    lake = Lake(s, local_root=os.path.join("/tmp", f"atde_ci_{int(time.time())}"))
    lake.write(S.land_bronze(s, os.path.join(data, "raw"), lag_s=conf["job"]["event_lag_s"]), "bronze_events")
    b = lake.read("bronze_events")
    lk = S.lookups(s, os.path.join(data, "lookups"))
    sv = dict(silver_edge=S.silver_edge(b), silver_proc=S.silver_proc(b, lk["falcon_aidmaster"], lk["identity_sid"]), silver_logon=S.silver_logon(b),
              silver_ai_req=S.silver_ai_req(b, lk["ip_host"]))
    out = L.run(s, sv, lk)
    c = conf["token_replay"]
    si = S.silver_signin(b)
    bl = T.user_asn_baseline(si, lk["geo_reference"], c["base_start"], c["base_end"])
    out["tr03_transitions"] = T.formatted(T.transitions(si, lk["geo_reference"], lk["corp_egress"], bl, c["det_start"], c["det_end"]))
    tmp = lake.local_root
    bad = {}
    for name, df in out.items():
        sub = "token_replay" if name.startswith("tr") else "lotl"
        g = os.path.join(REPO, "tests", "golden", sub, name + ".csv")
        p = os.path.join(tmp, name + ".csv")
        write_csv(df, p)
        summ = D.summarize(D.diff_rows(D.read(g), D.read(p), D.KEYS[name]))
        if not summ["identical"]:
            bad[name] = summ
    assert not bad, bad
    return f"{len(out)} outputs identical to golden"


def main():
    groups = sys.argv[1:] or ["static", "unit", "regression"]
    fns = [f for f in globals().values() if callable(f) and getattr(f, "group", None) in groups]
    for f in fns:
        t0 = time.time()
        try:
            note = f() or ""
            RESULTS.append((f.group, f.__name__, "PASS", note, round(time.time() - t0, 1)))
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            RESULTS.append((f.group, f.__name__, "FAIL", str(e)[:300], round(time.time() - t0, 1)))
        print(f"{RESULTS[-1][2]:4}  {f.group:10}  {f.__name__}  {RESULTS[-1][3]}  ({RESULTS[-1][4]} s)", flush=True)
    json.dump([dict(group=g, test=n, result=r, note=x, seconds=t) for g, n, r, x, t in RESULTS], open(os.environ.get("ATDE_CI_REPORT", "/tmp/atde_ci_report.json"), "w"), indent=1)
    sys.exit(0 if all(r[2] == "PASS" for r in RESULTS) else 1)


if __name__ == "__main__":
    main()
