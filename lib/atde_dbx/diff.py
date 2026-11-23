"""Validation diff between two result sets of the same detection (Splunk export, Databricks output or reference engine).

Rows are matched on a key; every other shared column is compared as text after a light normalization (CRLF, surrounding spaces, integer-valued
floats such as 70.0 vs 70). Each row gets a status: match, value_mismatch (with the differing columns), only_left or only_right.
Pure Python so the same code runs in a notebook, in CI and in the training toolchain.
"""
import csv

KEYS = {  # result -> key columns
    "a01_sd_hits": ["hit_id"], "a02_ec01": ["hit_id"], "a03_ep01": ["hit_id"], "a04_ai01": ["hit_id"],
    "a05_risk_events": ["hit_id", "risk_object", "risk_object_type"], "a06_notables": ["risk_object", "risk_object_type"],
    "a06b_notables_m1": ["risk_object"], "tr03_transitions": ["tr_id"], "tr04_alerts_v2": ["tr_id"], "tr05_alerts_v3": ["tr_id"],
    "tr09_risk_events": ["hit_id"], "m8_tr_user_asn_baseline": ["user", "asn"],
    "m8_edge_admin_baseline": ["peer_group", "asn"], "m8_edge_admin_ip_baseline": ["device", "user", "src_ip"],
    "m8_edge_service_baseline": ["device", "dest", "account"], "m8_ai_peer_baseline": ["peer_group"], "m8_ai_principal_baseline": ["principal"],
    "m8_ai_origin_baseline": ["principal", "origin_host"], "m8_ai_hour_baseline": ["principal", "hour_of_day"],
    "m8_encoded_parent_baseline": ["parent_process_name"], "m8_admin_baseline": ["user", "dest", "role"], "m8_service_baseline": ["svc_name"],
}


def norm(v):
    v = "" if v is None else str(v).replace("\r", "").strip()
    if v.count(".") == 1 and v.replace(".", "").replace("-", "").isdigit() and set(v.split(".")[1]) == {"0"}:
        return v.split(".")[0]
    return v


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def diff_rows(left, right, keys, cols=None):
    cols = cols or [c for c in (left[0].keys() if left else right[0].keys() if right else []) if c in (right[0] if right else left[0])]
    L = {tuple(norm(r[k]) for k in keys): r for r in left}
    R = {tuple(norm(r[k]) for k in keys): r for r in right}
    out = []
    for k in sorted(set(L) | set(R)):
        if k not in R:
            out.append(dict(key="|".join(k), status="only_left", columns=""))
        elif k not in L:
            out.append(dict(key="|".join(k), status="only_right", columns=""))
        else:
            bad = [c for c in cols if c in L[k] and c in R[k] and norm(L[k][c]) != norm(R[k][c])]
            out.append(dict(key="|".join(k), status="value_mismatch" if bad else "match", columns=";".join(bad)))
    return out


def summarize(rows):
    s = {"match": 0, "value_mismatch": 0, "only_left": 0, "only_right": 0}
    for r in rows:
        s[r["status"]] += 1
    s["rows"] = len(rows)
    s["identical"] = s["match"] == len(rows)
    return s


def diff_files(name, left_path, right_path):
    return diff_rows(read(left_path), read(right_path), KEYS[name])
