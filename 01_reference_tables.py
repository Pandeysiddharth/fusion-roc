# Databricks notebook source
# MAGIC %md
# MAGIC # Fusion ROC · Rules control panel
# MAGIC
# MAGIC Every business rule lives in a **rule table**, not in code. Switch a rule on or off, change a threshold or add a new rule here; the scheduled pipeline (notebooks 02 and 03) reads the tables on its next run. No code change, no redeployment.
# MAGIC
# MAGIC | Rule table | What it controls | How to change |
# MAGIC |---|---|---|
# MAGIC | `ref_alert_rules` | Alert rules R1-R10 (+ any you add): on / off / **test**, threshold, recipients, level | Toggle widgets below; thresholds and new rules via SQL (examples at the end) |
# MAGIC | `ref_exclusions` | Records left out of the counts (Insider noise patterns, DLP Korea group and 4 policies) | Toggle widgets below; add rows via SQL |
# MAGIC | `ref_weights` | Fusion DEFCON: which domains are included, weights, floor, override values | Toggle domains below; values via SQL |
# MAGIC | `ref_report_rules` | 9 AM report: spike factor, hourly spike minimum, notable list size | Values via SQL |
# MAGIC | `ref_severity_map` | Source severity values mapped to Critical / High / Medium / S@R / Low | Via SQL |
# MAGIC | `ref_correlation_rules` | Correlation: which link types are used (explicit reference, same third party, same country), windows, signal settings | Toggle link types below; values via SQL |
# MAGIC
# MAGIC **How to use the toggles**
# MAGIC 1. Run the notebook once: it creates any missing rule table and shows every toggle with its **current** value.
# MAGIC 2. Change the toggles you want, set **a · Save toggles** to `yes`, and run again.
# MAGIC 3. Set **a · Save toggles** back to `no`.
# MAGIC
# MAGIC **test** (alerts only) = shadow mode: the rule runs and writes to `gold_alert_shadow`, but nobody is notified. Use it to try a new or changed rule safely.
# MAGIC
# MAGIC If someone changed the tables directly, set **a · Refresh toggles** to `yes` and run twice so the toggles show the table values.
# MAGIC
# MAGIC Every change is recorded in Delta table history (`DESCRIBE HISTORY ref_alert_rules`) and can be undone with `RESTORE TABLE ... TO VERSION AS OF n`.

# COMMAND ----------

dbutils.widgets.text("catalog", "situational_awareness", "Catalog")
dbutils.widgets.text("schema", "situational_awareness_schema", "Schema")
dbutils.widgets.dropdown("a_save", "no", ["no", "yes"], "a · Save toggles")
dbutils.widgets.dropdown("a_refresh", "no", ["no", "yes"], "a · Refresh toggles from tables")
dbutils.widgets.dropdown("a_reset", "no", ["no", "yes"], "a · RESET all rules to defaults")
CATALOG = dbutils.widgets.get("catalog")
SCHEMA  = dbutils.widgets.get("schema")
spark.sql(f"USE CATALOG `{CATALOG}`")
spark.sql(f"USE SCHEMA `{SCHEMA}`")
spark.sql("SET TIME ZONE 'GMT'")
from pyspark.sql import Row
def cols(t):
    return [f.name for f in spark.table(t).schema] if spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.{t}") else []

# COMMAND ----------

# Default rules (as agreed with the Fusion team). Used to create the tables and by RESET.
ALERT_RULES = [
  ('R1', 'Fusion DEFCON band change', 'on', None, 'Teams + duty manager email', 'FUSION', 'Either direction',
   r"""
SELECT 'FUSION' AS domain_group,
       concat('FUSION|', CAST(dt AS STRING), '|', prev_band, '>', band) AS entity_key,
       concat('Fusion DEFCON ', prev_band, ' -> ', band, ' (', CAST(round(score, 2) AS STRING), ')') AS title,
       reason AS detail
FROM (SELECT *, lag(band) OVER (PARTITION BY domain ORDER BY computed_at) AS prev_band,
             row_number() OVER (PARTITION BY domain ORDER BY computed_at DESC) AS rn
      FROM gold_defcon_live)
WHERE rn = 1 AND domain = 'FUSION' AND prev_band IS NOT NULL AND band <> prev_band
"""),
  ('R2', 'Domain DEFCON moved up a band', 'on', None, 'Teams', 'DOMAIN', None,
   r"""
SELECT domain AS domain_group,
       concat(domain, '|', CAST(dt AS STRING), '|', band) AS entity_key,
       concat(domain, ' DEFCON up to ', band, ' (', CAST(round(score, 2) AS STRING), ')') AS title,
       reason AS detail
FROM (SELECT *, lag(band_rank) OVER (PARTITION BY domain ORDER BY computed_at) AS prev_rank,
             row_number() OVER (PARTITION BY domain ORDER BY computed_at DESC) AS rn
      FROM gold_defcon_live)
WHERE rn = 1 AND domain <> 'FUSION' AND prev_rank IS NOT NULL AND band_rank > prev_rank
"""),
  ('R3', 'Critical incident', 'off', None, 'Teams + email', 'DOMAIN', 'Off: single incidents can be false alarms (initial severity). Covered by R10.',
   r"""
SELECT domain_group, incident_key AS entity_key,
       concat('Critical incident ', incident_id, ' (', coalesce(country, '-'), ')') AS title,
       concat_ws(' | ', incident_type, status) AS detail
FROM silver_unified_incident
WHERE lifecycle = 'Open' AND severity_norm = 'Critical'
  AND coalesce(logged_date, incident_date) >= current_timestamp() - INTERVAL 24 HOURS
  AND first_seen_at >= current_timestamp() - INTERVAL 24 HOURS
"""),
  ('R4', 'New High-severity incident', 'off', None, 'Teams', 'DOMAIN', 'Off: single incidents can be false alarms (initial severity). Covered by R10.',
   r"""
SELECT domain_group, incident_key AS entity_key,
       concat('High incident ', incident_id, ' in ', domain_group, ' (', coalesce(country, '-'), ')') AS title,
       concat_ws(' | ', incident_type, status) AS detail
FROM silver_unified_incident
WHERE lifecycle = 'Open' AND severity_norm = 'High'
  AND coalesce(logged_date, incident_date) >= current_timestamp() - INTERVAL 24 HOURS
  AND first_seen_at >= current_timestamp() - INTERVAL 24 HOURS
"""),
  ('R5', 'Escalated to CISO', 'on', None, 'Teams + email', 'DOMAIN', None,
   r"""
SELECT domain_group, incident_key AS entity_key,
       concat('Escalated to CISO: ', incident_id) AS title,
       concat_ws(' | ', severity_norm, incident_type) AS detail
FROM silver_unified_incident
WHERE escalated_to_CISO = 'yes'
  AND coalesce(logged_date, incident_date) >= current_timestamp() - INTERVAL 24 HOURS
  AND first_seen_at >= current_timestamp() - INTERVAL 24 HOURS
"""),
  ('R6', 'External exposure confirmed', 'on', 9.0, 'Teams', 'FUSION', 'Hunt Impacted, or open finding with CVSS >= threshold',
   r"""
SELECT 'EASM' AS domain_group, concat('HUNT|', CAST(id AS STRING)) AS entity_key,
       concat('Exposure confirmed: ', CVE) AS title, title AS detail
FROM silver_easm_hunts WHERE impact = 'Impacted'
UNION ALL
SELECT 'EASM', concat('FINDING|', CAST(id AS STRING)),
       concat('Critical open finding (CVSS ', CAST(cvssv3_score AS STRING), ')'), title
FROM silver_easm_findings WHERE status = 'open' AND cvssv3_score >= {threshold}
"""),
  ('R7', 'Email DLP spike', 'on', 3.0, 'Teams', 'DLP', 'High quarantine alerts in last hour > threshold x 30-day hourly average (min 5)',
   r"""
SELECT 'EMAIL_DLP' AS domain_group,
       concat('PP|', date_format(current_timestamp(), 'yyyy-MM-dd HH')) AS entity_key,
       concat('Email DLP spike: ', CAST(last_hour AS STRING), ' High alerts in the last hour') AS title,
       concat('30-day hourly average: ', CAST(round(avg_hour, 2) AS STRING)) AS detail
FROM (
  SELECT count_if(Incident_Date_Time >= current_timestamp() - INTERVAL 1 HOUR) AS last_hour,
         count_if(Incident_Date_Time >= current_timestamp() - INTERVAL 30 DAYS) / (30 * 24) AS avg_hour
  FROM silver_proofpoint_alert WHERE severity = 'High'
)
WHERE last_hour >= 5 AND last_hour > {threshold} * avg_hour
"""),
  ('R8', 'Cross-domain country match', 'on', 2.0, 'Dashboard + report', 'FUSION', 'Same country in >= threshold domains, Medium+ in 24h',
   r"""
SELECT 'CROSS' AS domain_group,
       concat('COUNTRY|', country, '|', CAST(current_date() AS STRING)) AS entity_key,
       concat('Medium+ incidents in ', CAST(n_domains AS STRING), ' domains for ', country) AS title,
       array_join(domains, ', ') AS detail
FROM (
  SELECT country, count(DISTINCT domain_group) AS n_domains, array_sort(collect_set(domain_group)) AS domains
  FROM silver_unified_incident
  WHERE severity_norm IN ('Critical', 'High', 'Medium')
    AND coalesce(logged_date, incident_date) >= current_timestamp() - INTERVAL 24 HOURS
    AND country IS NOT NULL AND country <> ''
  GROUP BY country
)
WHERE n_domains >= {threshold}
"""),
  ('R9', 'Data stale', 'on', 30.0, 'Platform email', 'OPERATIONAL', 'Silver not refreshed for > threshold minutes',
   r"""
SELECT 'OPS' AS domain_group,
       concat('STALE|', date_format(current_timestamp(), 'yyyy-MM-dd HH')) AS entity_key,
       'Silver data is stale' AS title,
       concat('Last refresh: ', CAST(last_refresh AS STRING)) AS detail
FROM (SELECT max(refreshed_at) AS last_refresh FROM silver_unified_incident)
WHERE last_refresh < current_timestamp() - make_dt_interval(0, 0, CAST({threshold} AS INT), 0)
"""),
  ('R10', 'Critical/High incidents in more than 3 domains', 'on', 4.0, 'Teams + email', 'FUSION', 'Critical/High incidents logged today (GMT) in >= threshold domains',
   r"""
SELECT 'CROSS' AS domain_group,
       concat('MULTI_DOMAIN_HIGH|', CAST(current_date() AS STRING)) AS entity_key,
       concat('Critical/High incidents in ', CAST(n_domains AS STRING), ' domains today') AS title,
       array_join(domains, ', ') AS detail
FROM (
  SELECT count(DISTINCT domain_group) AS n_domains, array_sort(collect_set(domain_group)) AS domains
  FROM silver_unified_incident
  WHERE severity_norm IN ('Critical', 'High') AND lifecycle <> 'Cancelled'
    AND date(coalesce(logged_date, incident_date)) = current_date()
)
WHERE n_domains >= {threshold}
"""),
]
EXCLUSIONS = [('X01', 'Insider', 'description_pattern', '%fusion%', 'Fusion correlation / test records'),
  ('X02', 'Insider', 'description_pattern', '%Fusion%', 'Fusion correlation / test records (capital F)'),
  ('X03', 'Insider', 'description_pattern', '%Data Exfiltration - Rule%', 'Rule-generated noise'),
  ('X04', 'Insider', 'description_pattern', 'Threat - SCB%', 'Threat sweep records'),
  ('X05', 'Insider', 'description_pattern', '[UC]%', 'Use-case validation records'),
  ('X06', 'Insider', 'description_pattern', '%Created for test%', 'Test records'),
  ('X07', 'Insider', 'description_pattern', '%created for test%', 'Test records'),
  ('X08', 'DLP', 'assignment_group', 'DLP Incident Management - KOREA', 'Korea assignment group excluded from DLP escalation count'),
  ('X09', 'DLP', 'policy', 'ms_bwo_restricted_Auto', 'Policy excluded from DLP escalation count'),
  ('X10', 'DLP', 'policy', 'ms_bwo_confidential_Auto', 'Policy excluded from DLP escalation count'),
  ('X11', 'DLP', 'policy', 'ms_bwo1_print_pci_pii', 'Policy excluded from DLP escalation count'),
  ('X12', 'DLP', 'policy', 'ms_bwo2_print_pci_pii', 'Policy excluded from DLP escalation count')]
WEIGHTS = [('weight_CDC', 0.14, True, 'CDC weight in Fusion'),
  ('weight_DBR', 0.14, True, 'DBR weight in Fusion'),
  ('weight_INSIDER', 0.14, True, 'Insider weight in Fusion'),
  ('weight_CTPS', 0.44, True, 'CTPS weight in Fusion (signed off)'),
  ('weight_DLP', 0.14, True, 'DLP weight in Fusion'),
  ('floor', 4.0, True, 'Minimum Fusion score'),
  ('override_critical_value', 9.1, True, 'Any domain > 9, or 2+ domains > 7: Fusion at least this'),
  ('override_four_value', 6.1, True, 'Fusion at least this when elevated domains >= override_four_count'),
  ('override_four_count', 4.0, True, 'Number of elevated domains for the 6.1 override'),
  ('override_three_value', 5.1, True, 'Fusion at least this when elevated domains = override_three_count'),
  ('override_three_count', 3.0, True, 'Number of elevated domains for the 5.1 override')]
CORRELATION_RULES = [
  # rule_id, rule_type, name, strength, window_hours, max_severity_rank, in_clusters, value, active, note
  ("L1", "link", "explicit_reference", "strong", None, None, True, None, True, "One incident quotes the other's ID (DBR -> DLP case, DLP -> DBR case, Insider -> source DLP case)"),
  ("L2", "link", "same_third_party", "medium", 168.0, None, True, None, True, "Same impacted third party within the window"),
  ("L3", "link", "same_country", "weak", 72.0, 2, False, None, True, "Same country, different domains, severity rank <= max (2 = High or worse), within the window"),
  ("S1", "setting", "link_lookback_days", None, None, None, None, 30.0, True, "How far back to look for incident links"),
  ("S2", "setting", "signal_lookback_days", None, None, None, None, 90.0, True, "Days of history used for signal correlation"),
  ("S3", "setting", "max_lag_days", None, None, None, None, 7.0, True, "Longest lead/lag tested between two signals"),
  ("S4", "setting", "min_observations", None, None, None, None, 20.0, True, "Minimum overlapping days to report a correlation"),
]
REPORT_RULES = [('spike_factor', 2.0, 'Daily spike: opened >= factor x 7-day average'),
  ('spike_min', 3.0, 'Daily spike: at least this many incidents'),
  ('hourly_spike_factor', 2.0, 'Hourly spike: peak hour >= factor x usual hourly rate'),
  ('hourly_spike_min', 10.0, 'Hourly spike: peak hour at least this many'),
  ('notable_min', 3.0, 'Notable list: every Critical/High plus at least this many in total'),
  ('watch_list_max', 20.0, 'Watch list: at most this many ongoing Critical/High incidents')]


# COMMAND ----------

# Create (or migrate) the rule tables. Existing settings are kept unless RESET = yes.
RESET = dbutils.widgets.get("a_reset") == "yes"
if RESET:
    for t in ["ref_alert_rules", "ref_exclusions", "ref_weights", "ref_report_rules", "ref_severity_map", "ref_correlation_rules"]:
        spark.sql(f"DROP TABLE IF EXISTS {t}")
    print("RESET: all rule tables dropped and recreated from defaults")

# ---- severity map
spark.sql("""
CREATE TABLE IF NOT EXISTS ref_severity_map (
  domain_group STRING NOT NULL COMMENT 'CDC, DBR, Insider, CTPS, DLP',
  raw_value STRING NOT NULL COMMENT 'Severity value exactly as in the source',
  severity_norm STRING NOT NULL COMMENT 'Critical, High, Medium, S@R, Low',
  severity_rank INT COMMENT '1 Critical, 2 High, 3 Medium, 4 S@R, 5 Low',
  note STRING
) COMMENT 'Maps each source severity vocabulary to one common scale'
""")
if spark.table("ref_severity_map").count() == 0:
    spark.sql("""INSERT INTO ref_severity_map VALUES
  ('CDC','2. Critical','Critical',1,NULL),
  ('CDC','3. High','High',2,NULL),
  ('CDC','4. Medium','Medium',3,NULL),
  ('CDC','5. Low','Low',5,NULL),
  ('CDC','1. S@R','S@R',4,'Service@Risk. Ranks between Medium and Low (confirmed by Fusion); the 1. prefix has no meaning'),
  ('DBR','High','High',2,'BIZRISKRATING / initial risk assessment'),
  ('DBR','Medium','Medium',3,NULL),
  ('DBR','Low','Low',5,NULL),
  ('Insider','High','High',2,'GRAM assessment'),
  ('Insider','Medium','Medium',3,NULL),
  ('Insider','Low','Low',5,NULL),
  ('CTPS','1 - Critical','Critical',1,NULL),
  ('CTPS','2 - High','High',2,NULL),
  ('CTPS','3 - Medium','Medium',3,NULL),
  ('CTPS','4 - Low','Low',5,NULL),
  ('DLP','5C','Critical',1,'DLP grade: Very High'),
  ('DLP','5D','Critical',1,'DLP grade: Very High'),
  ('DLP','5E','Critical',1,'DLP grade: Very High'),
  ('DLP','5A','High',2,'DLP grade: High'),
  ('DLP','5B','High',2,'DLP grade: High'),
  ('DLP','4C','High',2,'DLP grade: High'),
  ('DLP','4D','High',2,'DLP grade: High'),
  ('DLP','4E','High',2,'DLP grade: High'),
  ('DLP','4A','Medium',3,'DLP grade: Medium'),
  ('DLP','4B','Medium',3,'DLP grade: Medium'),
  ('DLP','3B','Medium',3,'DLP grade: Medium'),
  ('DLP','3C','Medium',3,'DLP grade: Medium'),
  ('DLP','3D','Medium',3,'DLP grade: Medium'),
  ('DLP','3E','Medium',3,'DLP grade: Medium'),
  ('DLP','2E','Medium',3,'DLP grade: Medium'),
  ('DLP','3A','Low',5,'DLP grade: Low'),
  ('DLP','2A','Low',5,'DLP grade: Low'),
  ('DLP','2B','Low',5,'DLP grade: Low'),
  ('DLP','2C','Low',5,'DLP grade: Low'),
  ('DLP','2D','Low',5,'DLP grade: Low'),
  ('DLP','1A','Low',5,'DLP grade: Low'),
  ('DLP','1B','Low',5,'DLP grade: Low'),
  ('DLP','1C','Low',5,'DLP grade: Low'),
  ('DLP','1D','Low',5,'DLP grade: Low'),
  ('DLP','1E','Low',5,'DLP grade: Low')
""")

# ---- exclusions (recreated if it is the old shape without rule_id)
if cols("ref_exclusions") and "rule_id" not in cols("ref_exclusions"):
    spark.sql("DROP TABLE ref_exclusions")
spark.sql("""
CREATE TABLE IF NOT EXISTS ref_exclusions (
  rule_id STRING NOT NULL, domain_group STRING NOT NULL,
  rule_type STRING NOT NULL COMMENT 'description_pattern (case-sensitive LIKE) | assignment_group | policy',
  pattern STRING NOT NULL, reason STRING, owner STRING, active BOOLEAN,
  updated_at TIMESTAMP
) COMMENT 'Records left out of the counts. active = false switches a rule off.'
""")
if spark.table("ref_exclusions").count() == 0:
    spark.createDataFrame([Row(rule_id=a, domain_group=b, rule_type=c, pattern=d, reason=e, owner="Fusion SA", active=True)
                           for a, b, c, d, e in EXCLUSIONS]) \
         .selectExpr("*", "current_timestamp() AS updated_at").write.mode("append").saveAsTable("ref_exclusions")

# ---- weights (recreated if it is the old shape without active)
if cols("ref_weights") and "active" not in cols("ref_weights"):
    spark.sql("DROP TABLE ref_weights")
spark.sql("""
CREATE TABLE IF NOT EXISTS ref_weights (
  item STRING NOT NULL, value DOUBLE NOT NULL,
  active BOOLEAN COMMENT 'For weight_<domain>: false leaves the domain out of Fusion DEFCON',
  note STRING, updated_at TIMESTAMP
) COMMENT 'Fusion DEFCON settings: domain weights and on/off, floor, override values'
""")
if spark.table("ref_weights").count() == 0:
    spark.createDataFrame([Row(item=a, value=float(b), active=c, note=d) for a, b, c, d in WEIGHTS]) \
         .selectExpr("*", "current_timestamp() AS updated_at").write.mode("append").saveAsTable("ref_weights")

# ---- report rules
spark.sql("""
CREATE TABLE IF NOT EXISTS ref_report_rules (item STRING NOT NULL, value DOUBLE NOT NULL, note STRING, updated_at TIMESTAMP)
COMMENT '9 AM report settings: spike definitions and list sizes'
""")
if spark.table("ref_report_rules").count() == 0:
    spark.createDataFrame([Row(item=a, value=float(b), note=c) for a, b, c in REPORT_RULES]) \
         .selectExpr("*", "current_timestamp() AS updated_at").write.mode("append").saveAsTable("ref_report_rules")

# ---- correlation rules (used by 05_correlation)
spark.sql("""
CREATE TABLE IF NOT EXISTS ref_correlation_rules (
  rule_id STRING NOT NULL, rule_type STRING NOT NULL COMMENT 'link | setting', name STRING NOT NULL,
  strength STRING, window_hours DOUBLE, max_severity_rank INT, in_clusters BOOLEAN, value DOUBLE,
  active BOOLEAN, note STRING, updated_at TIMESTAMP
) COMMENT 'Correlation settings: which link types are used, their windows, and signal-correlation settings'
""")
if spark.table("ref_correlation_rules").count() == 0:
    spark.createDataFrame([Row(rule_id=a, rule_type=b, name=c, strength=d, window_hours=e, max_severity_rank=f,
                               in_clusters=g, value=h, active=i, note=j) for a, b, c, d, e, f, g, h, i, j in CORRELATION_RULES],
                          "rule_id string, rule_type string, name string, strength string, window_hours double, max_severity_rank int, in_clusters boolean, value double, active boolean, note string") \
         .selectExpr("*", "current_timestamp() AS updated_at").write.mode("append").saveAsTable("ref_correlation_rules")

# ---- alert rules (migrates the earlier table created by notebook 03; keeps existing settings)
spark.sql("""
CREATE TABLE IF NOT EXISTS ref_alert_rules (
  rule_id STRING, rule_name STRING, level STRING, threshold DOUBLE, enabled BOOLEAN, notify STRING, note STRING,
  level_follows STRING, status STRING, condition_sql STRING, updated_at TIMESTAMP
) COMMENT 'Alert rules. status: on / off / test (shadow). condition_sql returns domain_group, entity_key, title, detail.'
""")
for col, typ in [("level_follows", "STRING"), ("status", "STRING"), ("condition_sql", "STRING"), ("updated_at", "TIMESTAMP")]:
    if col not in cols("ref_alert_rules"):
        spark.sql(f"ALTER TABLE ref_alert_rules ADD COLUMNS ({col} {typ})")
spark.createDataFrame([Row(rule_id=a, rule_name=b, status=c, threshold=(float(d) if d is not None else None), notify=e,
                           level_follows=f, note=g, condition_sql=h.strip()) for a, b, c, d, e, f, g, h in ALERT_RULES],
                      "rule_id string, rule_name string, status string, threshold double, notify string, level_follows string, note string, condition_sql string") \
     .createOrReplaceTempView("default_alert_rules")
spark.sql("""
MERGE INTO ref_alert_rules t
USING default_alert_rules s ON t.rule_id = s.rule_id
WHEN MATCHED THEN UPDATE SET
  t.condition_sql = coalesce(t.condition_sql, s.condition_sql),
  t.level_follows = coalesce(t.level_follows, s.level_follows),
  t.status        = coalesce(t.status, CASE WHEN t.enabled THEN 'on' ELSE 'off' END)
WHEN NOT MATCHED THEN INSERT (rule_id, rule_name, level, threshold, enabled, notify, note, level_follows, status, condition_sql, updated_at)
  VALUES (s.rule_id, s.rule_name,
          CASE WHEN s.level_follows = 'OPERATIONAL' THEN 'Operational' ELSE concat('Follows ', s.level_follows, ' DEFCON band') END,
          s.threshold, s.status = 'on', s.notify, s.note, s.level_follows, s.status, s.condition_sql, current_timestamp())
""")
print("rule tables ready")

# COMMAND ----------

# Toggles: one per rule, created from the CURRENT table values.
if dbutils.widgets.get("a_refresh") == "yes":
    for w in [r.rule_id for r in spark.table("ref_alert_rules").collect()]:
        try: dbutils.widgets.remove(f"b_alert_{w}")
        except Exception: pass
    for w in [r.rule_id for r in spark.table("ref_exclusions").collect()]:
        try: dbutils.widgets.remove(f"c_excl_{w}")
        except Exception: pass
    for d in ["CDC", "DBR", "INSIDER", "CTPS", "DLP"]:
        try: dbutils.widgets.remove(f"d_fusion_{d}")
        except Exception: pass
    for w in [r.rule_id for r in spark.sql("SELECT rule_id FROM ref_correlation_rules WHERE rule_type = 'link'").collect()]:
        try: dbutils.widgets.remove(f"e_link_{w}")
        except Exception: pass
    print("Toggles removed. Set 'a · Refresh toggles' to no and run again to rebuild them from the tables.")
    dbutils.notebook.exit("refreshed")

alert_rows = spark.sql("SELECT rule_id, rule_name, status FROM ref_alert_rules ORDER BY length(rule_id), rule_id").collect()
excl_rows  = spark.sql("SELECT rule_id, domain_group, rule_type, pattern, active FROM ref_exclusions ORDER BY rule_id").collect()
dom_rows   = spark.sql("SELECT item, active FROM ref_weights WHERE item LIKE 'weight_%' ORDER BY item").collect()
link_rows  = spark.sql("SELECT rule_id, name, active FROM ref_correlation_rules WHERE rule_type = 'link' ORDER BY rule_id").collect()

for r in alert_rows:
    dbutils.widgets.dropdown(f"b_alert_{r.rule_id}", r.status or "off", ["on", "off", "test"], f"b · Alert {r.rule_id} · {r.rule_name}"[:60])
for r in excl_rows:
    dbutils.widgets.dropdown(f"c_excl_{r.rule_id}", "on" if r.active else "off", ["on", "off"],
                             f"c · Exclude {r.domain_group} {r.rule_type}: {r.pattern}"[:60])
for r in dom_rows:
    d = r.item.replace("weight_", "")
    dbutils.widgets.dropdown(f"d_fusion_{d}", "on" if r.active else "off", ["on", "off"], f"d · Include {d} in Fusion DEFCON")
for r in link_rows:
    dbutils.widgets.dropdown(f"e_link_{r.rule_id}", "on" if r.active else "off", ["on", "off"], f"e · Correlation link {r.rule_id}: {r.name}"[:60])

# COMMAND ----------

# Save the toggles to the rule tables (only when 'a · Save toggles' = yes)
if dbutils.widgets.get("a_save") == "yes":
    changes = []
    for r in alert_rows:
        v = dbutils.widgets.get(f"b_alert_{r.rule_id}")
        if v != (r.status or "off"):
            spark.sql(f"UPDATE ref_alert_rules SET status = '{v}', enabled = {str(v == 'on').lower()}, updated_at = current_timestamp() WHERE rule_id = '{r.rule_id}'")
            changes.append(f"alert {r.rule_id}: {r.status} -> {v}")
    for r in excl_rows:
        v = dbutils.widgets.get(f"c_excl_{r.rule_id}") == "on"
        if v != bool(r.active):
            spark.sql(f"UPDATE ref_exclusions SET active = {str(v).lower()}, updated_at = current_timestamp() WHERE rule_id = '{r.rule_id}'")
            changes.append(f"exclusion {r.rule_id}: {'on' if r.active else 'off'} -> {'on' if v else 'off'}")
    for r in dom_rows:
        d = r.item.replace("weight_", "")
        v = dbutils.widgets.get(f"d_fusion_{d}") == "on"
        if v != bool(r.active):
            spark.sql(f"UPDATE ref_weights SET active = {str(v).lower()}, updated_at = current_timestamp() WHERE item = '{r.item}'")
            changes.append(f"Fusion domain {d}: {'on' if r.active else 'off'} -> {'on' if v else 'off'}")
    for r in link_rows:
        v = dbutils.widgets.get(f"e_link_{r.rule_id}") == "on"
        if v != bool(r.active):
            spark.sql(f"UPDATE ref_correlation_rules SET active = {str(v).lower()}, updated_at = current_timestamp() WHERE rule_id = '{r.rule_id}'")
            changes.append(f"correlation link {r.rule_id}: {'on' if r.active else 'off'} -> {'on' if v else 'off'}")
    print("Saved:" if changes else "No changes to save.")
    for ch in changes: print("  ", ch)
    print("Now set 'a · Save toggles' back to no.")
else:
    print("View only. To save toggle changes set 'a · Save toggles' = yes and run again.")

# COMMAND ----------

display(spark.sql("SELECT rule_id, rule_name, status, threshold, level_follows, notify, note, updated_at FROM ref_alert_rules ORDER BY length(rule_id), rule_id"))

# COMMAND ----------

display(spark.sql("SELECT rule_id, domain_group, rule_type, pattern, active, reason, updated_at FROM ref_exclusions ORDER BY rule_id"))

# COMMAND ----------

display(spark.sql("SELECT item, value, active, note, updated_at FROM ref_weights ORDER BY item"))
display(spark.sql("SELECT item, value, note, updated_at FROM ref_report_rules ORDER BY item"))
display(spark.sql("SELECT * FROM ref_correlation_rules ORDER BY rule_id"))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Change a value, add a rule (SQL)
# MAGIC
# MAGIC **Change a threshold** (e.g. R10 to 3 or more domains)
# MAGIC ```sql
# MAGIC UPDATE ref_alert_rules SET threshold = 3, updated_at = current_timestamp() WHERE rule_id = 'R10';
# MAGIC ```
# MAGIC
# MAGIC **Change a Fusion weight or override value**
# MAGIC ```sql
# MAGIC UPDATE ref_weights SET value = 0.40, updated_at = current_timestamp() WHERE item = 'weight_CTPS';
# MAGIC ```
# MAGIC
# MAGIC **Add an exclusion** (it applies on the next run)
# MAGIC ```sql
# MAGIC INSERT INTO ref_exclusions VALUES ('X13', 'Insider', 'description_pattern', '%simulation%', 'Simulation exercises', 'Fusion SA', true, current_timestamp());
# MAGIC ```
# MAGIC
# MAGIC **Add a new alert rule** - start it in `test` (shadow), check `gold_alert_shadow`, then switch it `on`.
# MAGIC The query must return four columns: `domain_group`, `entity_key` (unique per thing alerted), `title`, `detail`. `{threshold}` is replaced with the rule's threshold.
# MAGIC ```sql
# MAGIC INSERT INTO ref_alert_rules (rule_id, rule_name, level, threshold, enabled, notify, note, level_follows, status, condition_sql, updated_at)
# MAGIC VALUES ('R11', 'Many open Insider High cases', 'Follows DOMAIN DEFCON band', 5, false, 'Teams',
# MAGIC         'More than threshold open Insider High cases', 'DOMAIN', 'test',
# MAGIC         'SELECT ''Insider'' AS domain_group, concat(''INS_OPEN_HIGH|'', CAST(current_date() AS STRING)) AS entity_key,
# MAGIC                 concat(CAST(n AS STRING), '' open Insider High cases'') AS title, '''' AS detail
# MAGIC          FROM (SELECT count(*) AS n FROM silver_unified_incident
# MAGIC                WHERE domain_group = ''Insider'' AND lifecycle = ''Open'' AND severity_norm = ''High'')
# MAGIC          WHERE n > {threshold}', current_timestamp());
# MAGIC ```
# MAGIC Then set **a · Refresh toggles** = yes, run twice, and the new rule appears as a toggle.
# MAGIC
# MAGIC A rule whose query fails is logged in `rule_run_log` and skipped; every other rule and the rest of the pipeline carry on.
