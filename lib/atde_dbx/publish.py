"""Publish Databricks detection output to the Splunk risk index so the analyst workflow does not change during the migration.

Each risk event gets a deterministic risk_id = md5(detection_id|hit_id|risk_object_type|risk_object). The outbox Delta table is merged on
risk_id, so a re-run or an overlapping lookback never duplicates a row, and only rows not yet sent are posted to the HTTP Event Collector.
"""
import hashlib
import json
import ssl
import urllib.error
import urllib.request

from pyspark.sql import functions as F

INDEX, SOURCETYPE, SOURCE = "atde_m8_risk", "atde:m8:dbx:risk", "databricks:atde_m8_detections"
COLS = ["event_time", "time", "risk_id", "detection_id", "contributor", "risk_object", "risk_object_type", "risk_score", "threat_object", "mitre_attack",
        "hit_id", "source_system", "job_run_id"]


def risk_rows(df, detection_id, job_run_id):
    """df: risk events with t (epoch), risk_object, risk_object_type, risk_score, contributor, threat_object, mitre_attack, hit_id."""
    return df.select(
        F.round(F.col("t").cast("double"), 3).alias("event_time"), F.date_format(F.timestamp_seconds(F.floor("t")), "yyyy-MM-dd'T'HH:mm:ss'Z'").alias("time"),
        F.md5(F.concat_ws("|", F.lit(detection_id), "hit_id", "risk_object_type", "risk_object")).alias("risk_id"), F.lit(detection_id).alias("detection_id"),
        "contributor", "risk_object", "risk_object_type", F.col("risk_score").cast("double").alias("risk_score"), "threat_object", "mitre_attack", "hit_id",
        F.lit("databricks").alias("source_system"), F.lit(job_run_id).alias("job_run_id"))


def to_ndjson(rows):
    """One JSON object per line, keys in COLS order: the file the training data app ships and the HEC event body.
    Contract: every risk event has an event time, a risk object and a score; a row without one is an error, never a silent index-time event."""
    out = []
    for r in rows:
        d = r.asDict() if hasattr(r, "asDict") else dict(r)
        missing = [k for k in ("event_time", "risk_id", "risk_object", "risk_score") if d.get(k) is None]
        if missing:
            raise ValueError(f"risk event contract: {missing} null in {d.get('hit_id')}")
        if isinstance(d.get("risk_score"), float) and d["risk_score"].is_integer():
            d["risk_score"] = int(d["risk_score"])   # 70.0 -> 70, as the SPL risk_score renders; 71.1 stays 71.1
        d["event_time"] = f"{float(d['event_time']):.3f}"   # milliseconds kept as text: TIME_FORMAT = %s.%3N
        out.append(json.dumps({k: d[k] for k in COLS}, separators=(",", ":")))
    return out


def post_hec(lines, url, token, verify=True, batch=100, index=INDEX):
    """POST to /services/collector/event. url like https://splunk.example:8088. The token must allow the index. Returns the number of events acknowledged."""
    ctx = None if verify else ssl._create_unverified_context()
    sent = 0
    for i in range(0, len(lines), batch):
        body = ""
        for ln in lines[i:i + batch]:
            ev = json.loads(ln)
            body += json.dumps(dict(time=float(ev["event_time"]), index=index, sourcetype=SOURCETYPE, source=SOURCE, event=ev), separators=(",", ":"))
        req = urllib.request.Request(url.rstrip("/") + "/services/collector/event", data=body.encode(), method="POST")
        req.add_header("Authorization", "Splunk " + token)
        try:
            with urllib.request.urlopen(req, context=ctx, timeout=60) as r:
                res = json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"HEC HTTP {e.code}: {e.read().decode()[:300]}") from None
            if res.get("code") != 0:
                raise RuntimeError(f"HEC error {res}")
        sent += len(lines[i:i + batch])
    return sent


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()
