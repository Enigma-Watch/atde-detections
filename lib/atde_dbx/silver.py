"""Bronze landing and silver normalization (PySpark). Each function is the Spark equivalent of a Splunk props.conf or normalization macro and says
which one in its docstring. Event time is floored to the second everywhere (the SPL does eval _time=floor(_time)).

Variance controls built in (see docs/field_mapping.md):
  V1 regexp_extract returns "" when the pattern does not match; SPL rex leaves the field null. Every extraction is wrapped in rx().
  V2 SPL stats ... by f1 f2 drops rows where any by-field is null; Spark groupBy keeps them. silver_proc drops null keys explicitly.
  V3 SPL lookups are exact, case-sensitive matches; joins here are exact too. CIDR lookups become integer range joins.
"""
from pyspark.sql import functions as F
from pyspark.sql import Window

SOURCES = {  # file name -> source; the Splunk sourcetype is atde:m8:<source>
    "netscaler.log": "citrix:netscaler", "iosxe.log": "cisco:iosxe", "ivanti_ics.log": "ivanti:ics",
    "bedrock_invocation.ndjson": "aws:bedrock", "cloudtrail.ndjson": "aws:cloudtrail", "mde_streaming.ndjson": "mde:ah",
    "falcon_fdr.ndjson": "falcon:fdr", "entra_signin.ndjson": "entra:signin", "okta_system_log.ndjson": "okta:system",
}

EVENT_TIME = {  # Spark SQL expressions on `raw` that reproduce the TIME_PREFIX / TIME_FORMAT of each sourcetype (props.conf)
    "citrix:netscaler": r"unix_timestamp(regexp_extract(raw, r'(\d{2}/\d{2}/\d{4}:\d{2}:\d{2}:\d{2}) GMT', 1), 'MM/dd/yyyy:HH:mm:ss')",
    "cisco:iosxe": r"unix_timestamp(regexp_replace(regexp_extract(raw, r'^\w{3}\s+\d+\s[\d:]+\s\S+\s\d+:\s(\w{3}\s+\d+\s\d{4}\s\d{2}:\d{2}:\d{2})', 1), r'\s+', ' '), 'MMM d yyyy HH:mm:ss')",
    "ivanti:ics": r"unix_timestamp(translate(regexp_extract(raw, r'^<\d+>1\s(\S+)Z', 1), 'T', ' '), 'yyyy-MM-dd HH:mm:ss')",
    "aws:bedrock": r"unix_timestamp(translate(substr(get_json_object(raw, '$.timestamp'), 1, 19), 'T', ' '), 'yyyy-MM-dd HH:mm:ss')",
    "aws:cloudtrail": r"unix_timestamp(translate(substr(get_json_object(raw, '$.eventTime'), 1, 19), 'T', ' '), 'yyyy-MM-dd HH:mm:ss')",
    "mde:ah": r"unix_timestamp(translate(substr(get_json_object(raw, '$.properties.Timestamp'), 1, 19), 'T', ' '), 'yyyy-MM-dd HH:mm:ss')",
    "falcon:fdr": r"floor(cast(get_json_object(raw, '$.timestamp') AS BIGINT) / 1000)",
    "entra:signin": r"unix_timestamp(translate(substr(get_json_object(raw, '$.createdDateTime'), 1, 19), 'T', ' '), 'yyyy-MM-dd HH:mm:ss')",
    "okta:system": r"unix_timestamp(translate(substr(get_json_object(raw, '$.published'), 1, 19), 'T', ' '), 'yyyy-MM-dd HH:mm:ss')",
}


def land_bronze(spark, raw_root, files=None, lag_s=30, backlog=None):
    """Bronze: one row per raw line with source, line number, event time and the time the line reached the landing zone.
    On Databricks the same reader runs against a Unity Catalog volume (Auto Loader is the streaming alternative)."""
    import os
    out = None
    for fn, src in SOURCES.items():
        if files and fn not in files:
            continue
        p = os.path.join(raw_root, fn)
        rdd = spark.read.text(p).rdd.zipWithIndex().map(lambda x: (x[0][0], x[1] + 1))
        df = spark.createDataFrame(rdd, "raw string, line_no long").withColumn("source", F.lit(src))
        df = df.withColumn("t", F.expr(EVENT_TIME[src]).cast("long"))
        ing = F.col("t") + F.lit(lag_s)
        if backlog and backlog["source"] in src:
            ing = F.when(F.col("t").between(backlog["start"], backlog["end"] - 1), F.lit(backlog["delivered"])).otherwise(ing)
        df = df.withColumn("ingest_t", ing.cast("long"))
        out = df if out is None else out.unionByName(df)
    return out.select("source", "line_no", "t", "ingest_t", "raw")


def rx(col, pattern, group=1):
    """regexp_extract that returns null (not "") when the pattern does not match: the SPL rex behaviour (variance control V1)."""
    return F.when(col.rlike(pattern), F.regexp_extract(col, pattern, group))


def ip_long(col):
    parts = F.split(col, r"\.")
    return (parts.getItem(0).cast("long") * 16777216 + parts.getItem(1).cast("long") * 65536 + parts.getItem(2).cast("long") * 256
            + parts.getItem(3).cast("long"))


def cidr_table(df, cidr_col="cidr"):
    """CIDR lookup table as integer ranges (Splunk match_type = CIDR(cidr))."""
    ip = F.split(F.col(cidr_col), "/").getItem(0)
    bits = F.split(F.col(cidr_col), "/").getItem(1).cast("int")
    size = F.pow(F.lit(2), F.lit(32) - bits).cast("long")
    return df.withColumn("ip_start", ip_long(ip)).withColumn("ip_end", ip_long(ip) + size - 1)


NS_RX = r'GMT (\S+) \S+ : default (\S+) CMD_EXECUTED \d+ \d+ :\s+User (\S+) - ADM_User \S+ - Remote_ip (\S+) - Command "(.*)" - Status "([^"]*)"$'
IO_RX = r"^\w{3}\s+\d+\s[\d:]+\s(\S+)\s\d+:\s[^%]*(%.*)$"
IO_LOGIN = r"^%SEC_LOGIN-5-(WEB)?LOGIN_SUCCESS: Login Success \[user: ([^\]]+)\] \[Source: ([^\]]+)\]"
IO_CFGLOG = r"^%PARSER-5-CFGLOG_LOGGEDCMD: User:(\S+) logged command:(.*)$"
IO_CONFIG_I = r"^%SYS-5-CONFIG_I: Configured from console by (\S+) on \S+ \(([^)]+)\)"
IO_CONFIG_P = r"^%SYS-5-CONFIG_P: Configured programmatically by process \S+ from console as (\S+) on line"
IO_LOGOUT = r"^%SYS-6-LOGOUT: User (\S+) has exited tty session \d+\(([^)]+)\)"
NS_CONFIG = r"^(add|set|unset|bind|unbind|rm|enable|disable|save|update|import|link|unlink|create|apply|reset|shell)\s"


def silver_edge(bronze):
    """Port of the m8_edge_norm macro (Module 7 m7_edge_norm): NetScaler CMD_EXECUTED and IOS XE login, config and logout messages."""
    e = bronze.where(F.col("source").isin("citrix:netscaler", "cisco:iosxe"))
    r = F.col("raw")
    e = e.select("t", "line_no", "ingest_t", "source", rx(r, NS_RX, 1).alias("ns_device"), rx(r, NS_RX, 3).alias("ns_user"), rx(r, NS_RX, 4).alias("ns_src"),
                 rx(r, NS_RX, 5).alias("ns_cmd0"), rx(r, NS_RX, 6).alias("ns_status"), rx(r, IO_RX, 1).alias("io_device"), rx(r, IO_RX, 2).alias("io_msg"))
    m = F.col("io_msg")
    web = rx(m, IO_LOGIN, 1)
    e = e.select("*", F.when(web != "", web).alias("io_web"), rx(m, IO_LOGIN, 2).alias("io_luser"), rx(m, IO_LOGIN, 3).alias("io_lsrc"),
                 rx(m, IO_CFGLOG, 1).alias("io_cuser"), rx(m, IO_CFGLOG, 2).alias("io_cmd"), rx(m, IO_CONFIG_I, 1).alias("io_iuser"),
                 rx(m, IO_CONFIG_I, 2).alias("io_isrc"), rx(m, IO_CONFIG_P, 1).alias("io_puser"), rx(m, IO_LOGOUT, 1).alias("io_ouser"),
                 rx(m, IO_LOGOUT, 2).alias("io_osrc"))
    e = e.withColumn("ns_cmd", F.regexp_replace("ns_cmd0", r'\\"', '"')).withColumn("_nslc", F.lower("ns_cmd"))
    ns = F.col("source") == "citrix:netscaler"
    e = e.withColumn("vendor", F.when(ns, "netscaler").otherwise("iosxe"))
    e = e.withColumn("device", F.coalesce("ns_device", "io_device"))
    e = e.withColumn("user", F.lower(F.coalesce("ns_user", "io_luser", "io_cuser", "io_iuser", "io_puser", "io_ouser")))
    e = e.withColumn("src_ip", F.coalesce("ns_src", "io_lsrc", "io_isrc", "io_osrc", F.lit("")))
    act = (F.when(ns & (F.col("ns_status") != "Success"), "failed")
           .when(ns & F.col("_nslc").like("login %"), "login").when(ns & F.col("_nslc").like("logout%"), "logout")
           .when(ns & F.col("_nslc").rlike(NS_CONFIG), "config").when(ns, "read")
           .when(F.col("io_luser").isNotNull(), "login").when(F.col("io_cuser").isNotNull() & F.col("io_cmd").like("!exec:%"), "read")
           .when(F.col("io_cuser").isNotNull() | F.col("io_iuser").isNotNull() | F.col("io_puser").isNotNull(), "config")
           .when(F.col("io_ouser").isNotNull(), "logout"))
    det = (F.when(ns, F.col("ns_cmd")).when(F.col("io_luser").isNotNull() & (F.col("io_web") == "WEB"), "web UI login")
           .when(F.col("io_luser").isNotNull(), "SSH login").when(F.col("io_cuser").isNotNull(), F.col("io_cmd"))
           .when(F.col("io_iuser").isNotNull(), "CONFIG_I configured from console")
           .when(F.col("io_puser").isNotNull(), "CONFIG_P configured programmatically (web UI)").when(F.col("io_ouser").isNotNull(), "logout"))
    e = e.withColumn("action", act).withColumn("detail", det).where(F.col("action").isNotNull())
    return e.select("t", "line_no", "ingest_t", "device", "vendor", "user", "src_ip", ip_long(F.col("src_ip")).alias("src_ip_long"), "action", "detail")


MDE_PROPS = ("Timestamp DeviceName ActionType FileName ProcessCommandLine ProcessId AccountName InitiatingProcessFileName LogonType RemoteIP "
             "RemoteUrl InitiatingProcessAccountName InitiatingProcessCommandLine").split()


def _mde(bronze):
    j = F.col("raw")
    cols = [F.get_json_object(j, f"$.properties.{c}").alias(c) for c in MDE_PROPS]
    return bronze.where(F.col("source") == "mde:ah").select("t", "ingest_t", F.get_json_object(j, "$.category").alias("category"), *cols) \
        .withColumn("dest", F.lower(F.split("DeviceName", r"\.").getItem(0)))


def silver_proc(bronze, lk_aidmaster, lk_sid):
    """Port of m8_proc_det / m8_proc_base: process creations from both EDRs, one row per process. The props.conf EVAL- and LOOKUP- fields of the
    two sourcetypes are rebuilt here. SPL `stats count by _time dest user process_id process_name parent_process_name process` merges the two
    views of a dual-landed process and drops rows with a null by-field (variance control V2)."""
    m = _mde(bronze).where(F.col("category") == "AdvancedHunting-DeviceProcessEvents").select(
        "t", "ingest_t", "dest", F.lower("AccountName").alias("user"), F.col("ProcessId").cast("string").alias("process_id"),
        F.lower("FileName").alias("process_name"), F.lower("InitiatingProcessFileName").alias("parent_process_name"), F.col("ProcessCommandLine").alias("process"))
    j = F.col("raw")
    f = bronze.where(F.col("source") == "falcon:fdr").select(
        "t", "ingest_t", F.get_json_object(j, "$.event_simpleName").alias("esn"), F.get_json_object(j, "$.aid").alias("aid"),
        F.get_json_object(j, "$.UserSid").alias("UserSid"), F.get_json_object(j, "$.RawProcessId").alias("process_id"),
        F.lower(F.regexp_replace(F.get_json_object(j, "$.ImageFileName"), r"^.*\\", "")).alias("process_name"),
        F.lower(F.get_json_object(j, "$.ParentBaseFileName")).alias("parent_process_name"), F.get_json_object(j, "$.CommandLine").alias("process")) \
        .where(F.col("esn") == "ProcessRollup2") \
        .join(lk_aidmaster.select("aid", "dest"), "aid", "left").join(lk_sid.select("UserSid", "user"), "UserSid", "left") \
        .select("t", "ingest_t", "dest", "user", "process_id", "process_name", "parent_process_name", "process")
    keys = ["t", "dest", "user", "process_id", "process_name", "parent_process_name", "process"]
    u = m.unionByName(f).dropna(subset=keys)
    return u.groupBy(*keys).agg(F.max("ingest_t").alias("ingest_t"), F.count(F.lit(1)).alias("views"))


def silver_logon(bronze):
    """Port of m8_logon_norm: Defender DeviceLogonEvents."""
    return _mde(bronze).where(F.col("category") == "AdvancedHunting-DeviceLogonEvents").select(
        "t", "ingest_t", "dest", F.lower("AccountName").alias("account"), F.col("LogonType").alias("logon_type"), F.col("RemoteIP").alias("remote_ip"),
        F.col("ActionType").alias("logon_action"))


AI_PATTERN = r"(powershell|base64|encodedcommand|wmic|nltest|domain admins|lsass|amsi|clear the (security|event) log|disable (defender|logging))"


def silver_ai_req(bronze, lk_ip_host):
    """Port of m8_ai_req_det / m8_ai_req_base without the window: one row per Bedrock request, the invocation log merged with its CloudTrail
    record on the request id (SPL stats ... by request_id). CloudTrail eventType is read from the JSON (in Splunk it needs spath because the
    indexed field is renamed extracted_eventType)."""
    j = F.col("raw")
    texts = F.expr("array_join(transform(from_json(get_json_object(raw, '$.input.inputBodyJson.messages'), "
                   "'array<struct<content:array<struct<text:string>>>>'), m -> array_join(transform(m.content, c -> c.text), ' ')), ' ')")
    br = bronze.where(F.col("source") == "aws:bedrock").select(
        "t", "ingest_t", F.get_json_object(j, "$.requestId").alias("request_id"), F.get_json_object(j, "$.identity.arn").alias("arn"),
        F.lit(None).cast("string").alias("src_ip"), F.get_json_object(j, "$.input.inputTokenCount").cast("long").alias("tin"),
        F.get_json_object(j, "$.output.outputTokenCount").cast("long").alias("tout"),
        F.coalesce(F.when(texts != "", texts), F.get_json_object(j, "$.input.inputBodyJson.inputText")).alias("prompt"))
    ct = bronze.where(F.col("source") == "aws:cloudtrail").where(
        (F.get_json_object(j, "$.eventSource") == "bedrock.amazonaws.com") & (F.get_json_object(j, "$.eventType") == "AwsApiCall")).select(
        "t", "ingest_t", F.get_json_object(j, "$.requestID").alias("request_id"), F.get_json_object(j, "$.userIdentity.arn").alias("arn"),
        F.get_json_object(j, "$.sourceIPAddress").alias("src_ip"), F.lit(None).cast("long").alias("tin"), F.lit(None).cast("long").alias("tout"),
        F.lit(None).cast("string").alias("prompt"))
    g = br.unionByName(ct).groupBy("request_id").agg(
        F.min("t").alias("t"), F.max("ingest_t").alias("ingest_t"), F.array_sort(F.collect_set("arn")).alias("arns"), F.min("src_ip").alias("src_ip"),
        F.max("tin").alias("tin"), F.max("tout").alias("tout"), F.array_sort(F.collect_set("prompt")).alias("prompts"))
    g = g.withColumn("principal", F.lower(F.regexp_replace(F.split(F.col("arns").getItem(0), "/").getItem(2), r"@corp\.atde\.lab$", "")))
    g = g.join(lk_ip_host.select(F.col("ip").alias("src_ip"), F.col("host").alias("_h")), "src_ip", "left")
    g = g.withColumn("origin_host", F.coalesce("_h", F.concat(F.lit("unknown:"), "src_ip")))
    g = g.withColumn("tokens", F.coalesce("tin", F.lit(0)) + F.coalesce("tout", F.lit(0)))
    g = g.withColumn("pattern", F.when(F.lower(F.array_join("prompts", " ")).rlike(AI_PATTERN), 1).otherwise(0))
    return g.select("t", "ingest_t", "request_id", "principal", "src_ip", "origin_host", "tokens", "pattern")


def silver_signin(bronze):
    """Part B: Entra ID sign-ins (Graph signIn) and Okta System Log sessions in one schema. Okta fields are read from the JSON; in Splunk the Okta
    eventType collides with the reserved eventtype field and must be read with spath."""
    j = F.col("raw")
    en = bronze.where(F.col("source") == "entra:signin").where(F.get_json_object(j, "$.status.errorCode") == "0").select(
        F.lit("entra").alias("idp"), "t", F.lower(F.split(F.get_json_object(j, "$.userPrincipalName"), "@").getItem(0)).alias("user"),
        F.get_json_object(j, "$.sessionId").alias("session_key"), F.get_json_object(j, "$.ipAddress").alias("ip"),
        F.get_json_object(j, "$.userAgent").alias("fp"), F.get_json_object(j, "$.id").alias("event_id"))
    ok = bronze.where(F.col("source") == "okta:system").where(
        F.get_json_object(j, "$.eventType").isin("user.session.start", "user.authentication.sso") & (F.get_json_object(j, "$.outcome.result") == "SUCCESS")).select(
        F.lit("okta").alias("idp"), "t", F.lower(F.split(F.get_json_object(j, "$.actor.alternateId"), "@").getItem(0)).alias("user"),
        F.get_json_object(j, "$.authenticationContext.rootSessionId").alias("session_key"), F.get_json_object(j, "$.client.ipAddress").alias("ip"),
        F.get_json_object(j, "$.client.userAgent.rawUserAgent").alias("fp"), F.get_json_object(j, "$.uuid").alias("event_id"))
    return en.unionByName(ok).withColumn("ip_long", ip_long(F.col("ip")))


def lookups(spark, root):
    """Reference tables (Splunk lookups) from CSV. On Databricks: a Unity Catalog volume path."""
    import os
    names = ["ip_asn", "ip_host", "edge_inventory", "edge_admins", "ai_principals", "falcon_aidmaster", "identity_sid", "geo_reference", "corp_egress"]
    out = {}
    for n in names:
        df = spark.read.option("header", True).csv(os.path.join(root, f"m8_{n}.csv"))
        if n in ("ip_asn", "geo_reference"):
            df = cidr_table(df)
        out[n] = df
    return out
