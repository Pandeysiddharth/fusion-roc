# Databricks notebook source
# MAGIC %md
# MAGIC # Fusion ROC · Correlation (phase 1)
# MAGIC
# MAGIC Finds what is connected, so analysts can see cross-domain stories and leading indicators.
# MAGIC
# MAGIC | Part | What it finds | Table(s) |
# MAGIC |---|---|---|
# MAGIC | **Incident links** | Pairs of incidents that belong together: one quotes the other's ID, same third party, or same country across domains | `gold_incident_links` |
# MAGIC | **Clusters** | Groups of linked incidents ("stories"), e.g. DLP case → Insider case → DBR breach | `gold_incident_clusters`, `gold_incident_cluster_members` |
# MAGIC | **Signal correlation** | Whether a rise in one daily signal tends to come before a rise in another (lead of 0–7 days) | `gold_signal_correlation` (+ `_history`) |
# MAGIC
# MAGIC Which link types are used, their time windows and the correlation settings live in `ref_correlation_rules` (switch link types on/off in **01_reference_tables**).
# MAGIC
# MAGIC **Schedule:** daily at 06:15 GMT, after the 06:00 close (02 `daily` → 03 `close`). Runs on serverless or any cluster.
# MAGIC
# MAGIC Correlation is a prompt for attention, not proof of cause. No staff identifiers are used in this phase.

# COMMAND ----------

dbutils.widgets.text("catalog", "situational_awareness", "Catalog")
dbutils.widgets.text("schema", "situational_awareness_schema", "Schema")
CATALOG = dbutils.widgets.get("catalog")
SCHEMA  = dbutils.widgets.get("schema")
spark.sql(f"USE CATALOG `{CATALOG}`")
spark.sql(f"USE SCHEMA `{SCHEMA}`")
spark.sql("SET TIME ZONE 'GMT'")
for t in ["silver_unified_incident", "gold_defcon_daily", "ref_correlation_rules"]:
    if not spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.{t}"):
        raise Exception(f"{t} not found - run 01_reference_tables, 02_silver_history and 03_gold first")

rules = spark.table("ref_correlation_rules").collect()
LINKS = {r.name: r for r in rules if r.rule_type == "link" and r.active}
SET = {r.name: r.value for r in rules if r.rule_type == "setting"}
LOOKBACK = int(SET.get("link_lookback_days", 30))
SIG_LOOKBACK = int(SET.get("signal_lookback_days", 90))
MAX_LAG = int(SET.get("max_lag_days", 7))
MIN_N = int(SET.get("min_observations", 20))
print(f"{CATALOG}.{SCHEMA} | active link types: {sorted(LINKS) or 'none'} | lookback {LOOKBACK} d | signals {SIG_LOOKBACK} d, lag 0-{MAX_LAG}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 1 · Incident links

# COMMAND ----------

TS = "coalesce(logged_date, incident_date)"
parts = []
if "explicit_reference" in LINKS:
    # a.referenceid holds the other incident's ID: DBR -> DLP case, DLP -> DBR case, Insider -> source DLP case
    parts.append(f"""
    SELECT a.incident_key AS key_x, b.incident_key AS key_y, 'explicit_reference' AS link_type,
           '{LINKS['explicit_reference'].strength}' AS strength,
           abs(unix_timestamp(a.ts) - unix_timestamp(b.ts)) / 3600 AS gap_hours,
           concat(a.domain_group, ' ', a.incident_id, ' quotes ', b.domain_group, ' ', b.incident_id) AS reason
    FROM recent a
    JOIN (SELECT incident_key, incident_id, domain_group, {TS} AS ts FROM silver_unified_incident) b
      ON a.referenceid = b.incident_id AND a.incident_key <> b.incident_key""")
if "same_third_party" in LINKS:
    w = LINKS["same_third_party"].window_hours or 168
    parts.append(f"""
    SELECT a.incident_key, b.incident_key, 'same_third_party', '{LINKS['same_third_party'].strength}',
           abs(unix_timestamp(a.ts) - unix_timestamp(b.ts)) / 3600,
           concat('Same third party: ', a.impacted_third_party)
    FROM recent a JOIN recent b
      ON a.impacted_third_party = b.impacted_third_party AND a.incident_key < b.incident_key
    WHERE a.impacted_third_party IS NOT NULL AND a.impacted_third_party <> ''
      AND abs(unix_timestamp(a.ts) - unix_timestamp(b.ts)) <= {w} * 3600""")
if "same_country" in LINKS:
    w = LINKS["same_country"].window_hours or 72
    mr = LINKS["same_country"].max_severity_rank or 2
    parts.append(f"""
    SELECT a.incident_key, b.incident_key, 'same_country', '{LINKS['same_country'].strength}',
           abs(unix_timestamp(a.ts) - unix_timestamp(b.ts)) / 3600,
           concat('Same country (', a.country, '), ', a.domain_group, ' and ', b.domain_group)
    FROM recent a JOIN recent b
      ON a.country = b.country AND a.domain_group < b.domain_group
    WHERE a.country IS NOT NULL AND a.country <> ''
      AND a.severity_rank <= {mr} AND b.severity_rank <= {mr}
      AND abs(unix_timestamp(a.ts) - unix_timestamp(b.ts)) <= {w} * 3600""")

if parts:
    spark.sql(f"""
    CREATE OR REPLACE TABLE gold_incident_links
    COMMENT 'Pairs of linked incidents (last {LOOKBACK} days). link_type: explicit_reference (strong), same_third_party (medium), same_country (weak).'
    AS
    WITH recent AS (
      SELECT incident_key, incident_id, domain_group, severity_norm, severity_rank, country,
             impacted_third_party, referenceid, {TS} AS ts
      FROM silver_unified_incident
      WHERE {TS} >= current_timestamp() - INTERVAL {LOOKBACK} DAYS AND lifecycle <> 'Cancelled'
    ),
    pairs AS ({" UNION ALL ".join(parts)}),
    norm AS (
      SELECT least(key_x, key_y) AS key_a, greatest(key_x, key_y) AS key_b, link_type,
             max(strength) AS strength, min(gap_hours) AS gap_hours, first(reason) AS reason
      FROM pairs GROUP BY 1, 2, 3
    )
    SELECT n.key_a, n.key_b, a.domain_group AS domain_a, b.domain_group AS domain_b,
           concat_ws(' + ', array_sort(array(a.domain_group, b.domain_group))) AS domain_pair,
           n.link_type, n.strength, round(n.gap_hours, 1) AS gap_hours, n.reason,
           greatest({TS.replace('logged_date', 'a.logged_date').replace('incident_date', 'a.incident_date')},
                    {TS.replace('logged_date', 'b.logged_date').replace('incident_date', 'b.incident_date')}) AS linked_at,
           current_timestamp() AS computed_at
    FROM norm n
    JOIN silver_unified_incident a ON a.incident_key = n.key_a
    JOIN silver_unified_incident b ON b.incident_key = n.key_b
    """)
else:
    spark.sql("""CREATE OR REPLACE TABLE gold_incident_links (key_a STRING, key_b STRING, domain_a STRING, domain_b STRING,
                 domain_pair STRING, link_type STRING, strength STRING, gap_hours DOUBLE, reason STRING,
                 linked_at TIMESTAMP, computed_at TIMESTAMP)""")
display(spark.sql("SELECT link_type, strength, count(*) AS links FROM gold_incident_links GROUP BY ALL ORDER BY links DESC"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 2 · Clusters (connected incidents)

# COMMAND ----------

import hashlib
cluster_types = [n for n, r in LINKS.items() if r.in_clusters]
edges = spark.sql(f"""SELECT key_a, key_b FROM gold_incident_links
                     WHERE link_type IN ({",".join("'" + t + "'" for t in cluster_types) or "''"})""").collect()

# union-find over the links
parent = {}
def find(x):
    parent.setdefault(x, x)
    while parent[x] != x:
        parent[x] = parent[parent[x]]
        x = parent[x]
    return x
for e in edges:
    ra, rb = find(e.key_a), find(e.key_b)
    if ra != rb:
        parent[max(ra, rb)] = min(ra, rb)
groups = {}
for k in list(parent):
    groups.setdefault(find(k), []).append(k)
members = []
for root, keys in groups.items():
    if len(keys) >= 2:
        cid = "C-" + hashlib.md5(min(keys).encode()).hexdigest()[:10]
        members += [(cid, k) for k in keys]
print(f"links used for clusters ({cluster_types}): {len(edges)} | clusters: {len({m[0] for m in members})}")

spark.createDataFrame(members or [("", "")], "cluster_id string, incident_key string") \
     .where("cluster_id <> ''").write.mode("overwrite").option("overwriteSchema", "true").saveAsTable("gold_incident_cluster_members")
spark.sql("COMMENT ON TABLE gold_incident_cluster_members IS 'Which incident belongs to which cluster (one row per incident in a cluster)'")

spark.sql(f"""
CREATE OR REPLACE TABLE gold_incident_clusters
COMMENT 'One row per cluster of linked incidents: size, domains involved, the story in time order, worst severity, still open?'
AS
SELECT m.cluster_id,
       count(*) AS incidents,
       count(DISTINCT i.domain_group) AS n_domains,
       array_sort(collect_set(i.domain_group)) AS domains,
       array_join(transform(array_sort(collect_list(named_struct('ts', {TS}, 'd', i.domain_group))), x -> x.d), ' → ') AS story,
       min({TS}) AS first_at, max({TS}) AS last_at,
       round((unix_timestamp(max({TS})) - unix_timestamp(min({TS}))) / 3600, 1) AS span_hours,
       min(i.severity_rank) AS worst_severity_rank,
       min_by(i.severity_norm, coalesce(i.severity_rank, 9)) AS worst_severity,
       count_if(i.lifecycle = 'Open') AS open_incidents,
       current_timestamp() AS computed_at
FROM gold_incident_cluster_members m
JOIN silver_unified_incident i ON i.incident_key = m.incident_key
GROUP BY m.cluster_id
""")
display(spark.sql("SELECT cluster_id, incidents, n_domains, story, worst_severity, open_incidents, span_hours FROM gold_incident_clusters ORDER BY n_domains DESC, incidents DESC LIMIT 20"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3 · Signal correlation (leading indicators)
# MAGIC Each signal is a daily series. To avoid "everything rises on Mondays" effects, each day is compared with the average of its previous 7 days (the **deviation**). For every pair of signals and every lead of 0–7 days, the correlation of deviations is measured.
# MAGIC A positive lead means **signal A moves first and signal B follows that many days later**.

# COMMAND ----------

import pandas as pd, numpy as np
series_sql = f"""
WITH days AS (SELECT explode(sequence(date_sub(current_date(), {SIG_LOOKBACK}), date_sub(current_date(), 1))) AS ds)
SELECT concat('incidents_', i.domain_group) AS signal, date({TS}) AS ds, CAST(count(*) AS DOUBLE) AS value
FROM silver_unified_incident i
WHERE date({TS}) BETWEEN date_sub(current_date(), {SIG_LOOKBACK}) AND date_sub(current_date(), 1)
GROUP BY ALL
UNION ALL
SELECT 'high_plus_incidents', date({TS}), CAST(count(*) AS DOUBLE) FROM silver_unified_incident
WHERE severity_norm IN ('Critical', 'High') AND date({TS}) BETWEEN date_sub(current_date(), {SIG_LOOKBACK}) AND date_sub(current_date(), 1)
GROUP BY ALL
UNION ALL
SELECT concat('defcon_', domain), dt, score FROM gold_defcon_daily
WHERE dt BETWEEN date_sub(current_date(), {SIG_LOOKBACK}) AND date_sub(current_date(), 1)
"""
optional = {
  "silver_proofpoint_alert": "SELECT 'quarantined_emails', date(Incident_Date_Time), CAST(count(*) AS DOUBLE) FROM silver_proofpoint_alert GROUP BY ALL",
  "gold_proofpoint_regulation_hourly": "SELECT 'proofpoint_regulation_alerts', date(alert_hour), CAST(sum(regulation_alerts) AS DOUBLE) FROM gold_proofpoint_regulation_hourly WHERE alert_hour < current_date() GROUP BY ALL",
  "gold_alert_event": "SELECT 'alerts_fired', date(first_seen_at), CAST(count(*) AS DOUBLE) FROM gold_alert_event GROUP BY ALL",
}
for t, q in optional.items():
    if spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.{t}"):
        series_sql += " UNION ALL " + q

pdf = spark.sql(series_sql).toPandas()
wide = pdf.pivot_table(index="ds", columns="signal", values="value", aggfunc="sum")
idx = pd.date_range(pd.Timestamp.today().normalize() - pd.Timedelta(days=SIG_LOOKBACK),
                    pd.Timestamp.today().normalize() - pd.Timedelta(days=1)).date
wide = wide.reindex(idx)
count_cols = [c for c in wide.columns if not c.startswith("defcon_") and c != "proofpoint_regulation_alerts"]
wide[count_cols] = wide[count_cols].fillna(0)            # no incidents that day = 0; DEFCON/regulation gaps stay empty
dev = wide - wide.rolling(7, min_periods=3).mean().shift(1)

def domain_of(sig):
    for d in ["CDC", "DBR", "INSIDER", "CTPS", "DLP", "FUSION"]:
        if sig.upper().endswith(d): return d
    return None

rows = []
sigs = list(dev.columns)
for a in sigs:
    for b in sigs:
        if a == b: continue
        for lag in range(0, MAX_LAG + 1):
            if lag == 0 and a > b: continue                 # same-day correlation is symmetric: keep one
            x, y = dev[a], dev[b].shift(-lag)
            ok = x.notna() & y.notna()
            n = int(ok.sum())
            if n < MIN_N or x[ok].std() == 0 or y[ok].std() == 0: continue
            r = float(np.corrcoef(x[ok], y[ok])[0, 1])
            strength = "strong" if abs(r) >= 0.6 else "moderate" if abs(r) >= 0.4 else "weak"
            same_domain = domain_of(a) is not None and domain_of(a) == domain_of(b)
            desc = (f"{a} and {b} move together on the same day" if lag == 0
                    else f"{a} tends to move {lag} day(s) before {b}")
            rows.append((a, b, int(lag), float(round(r, 3)), int(n), strength, bool(same_domain), desc))

out = pd.DataFrame(rows, columns=["signal_a", "signal_b", "lead_days", "correlation", "observations", "strength", "same_domain", "description"])
SIG_SCHEMA = "signal_a string, signal_b string, lead_days bigint, correlation double, observations bigint, strength string, same_domain boolean, description string"
sdf = (spark.createDataFrame(rows, SIG_SCHEMA) if rows
       else spark.createDataFrame([], SIG_SCHEMA)) \
           .selectExpr("current_date() AS run_date", "*", "current_timestamp() AS computed_at")
sdf.write.mode("overwrite").option("overwriteSchema", "true").saveAsTable("gold_signal_correlation")
spark.sql(f"COMMENT ON TABLE gold_signal_correlation IS 'Latest correlation between daily signal deviations, signal_a leading signal_b by lead_days (0-{MAX_LAG}). same_domain = both signals from one domain (often expected, e.g. incidents vs DEFCON).'")
if not spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.gold_signal_correlation_history"):
    sdf.limit(0).write.saveAsTable("gold_signal_correlation_history")
spark.sql("DELETE FROM gold_signal_correlation_history WHERE run_date = current_date()")
spark.sql("INSERT INTO gold_signal_correlation_history SELECT * FROM gold_signal_correlation")
print(f"signals: {len(sigs)} | pairs reported: {len(out)}")

# COMMAND ----------

display(spark.sql("""
  SELECT signal_a, signal_b, lead_days, correlation, observations, strength, description
  FROM gold_signal_correlation
  WHERE NOT same_domain AND lead_days > 0 AND strength IN ('strong', 'moderate')
  ORDER BY abs(correlation) DESC LIMIT 25
"""))

# COMMAND ----------

# MAGIC %md
# MAGIC ## How to read the results
# MAGIC * **Links and clusters** are facts about the data: these incidents quote each other, share a third party, or happened in the same country close together.
# MAGIC * **Signal correlations** are patterns, not causes. A strong lead (e.g. DLP incidents moving 2 days before DBR incidents) is worth reviewing with the Fusion team; if it holds over several weeks it can become a leading-indicator alert rule (phase 2), started in **test** mode.
# MAGIC * On synthetic data, signal correlations are mostly noise; the planted chain **S18** (DLP → Insider → DBR) shows up as a 3-domain cluster.
