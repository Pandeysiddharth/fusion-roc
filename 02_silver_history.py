# Databricks notebook source
# MAGIC %md
# MAGIC # Fusion ROC · Silver history
# MAGIC
# MAGIC Turns the 24-hour source queries into tables that keep **every incident and its latest state**.
# MAGIC
# MAGIC | Mode | When | What it does |
# MAGIC |---|---|---|
# MAGIC | `backfill` | once (re-run to rebuild) | Recreates the Silver tables from the last `backfill_days`, rebuilds daily snapshots |
# MAGIC | `refresh` | every 15 min | MERGE the last 24h of incidents and Proofpoint alerts; rebuild watchTowr tables |
# MAGIC | `daily` | 06:00 | 7-day sweep (late-logged cases), reconcile stale Open rows against the source, write today's snapshot |
# MAGIC
# MAGIC The unified incident logic below is **unified_incident_v5** exactly, with the `INTERVAL 24 HOURS` window made a parameter.
# MAGIC It is stored once as the view `v_unified_incident_24h`; backfill and the daily sweep reuse the same text with a wider window.
# MAGIC
# MAGIC **Tables written:** `silver_unified_incident`, `silver_incident_daily_snapshot`, `silver_proofpoint_alert`, `silver_easm_hunts`, `silver_easm_findings`.  
# MAGIC Run **01_reference_tables** first: `severity_norm` comes from `ref_severity_map`, and the Insider noise filters come from `ref_exclusions` (switch them on/off in the rules control panel).

# COMMAND ----------

dbutils.widgets.text("catalog", "situational_awareness", "Catalog")
dbutils.widgets.text("schema", "situational_awareness_schema", "Schema")
CATALOG = dbutils.widgets.get("catalog")
SCHEMA  = dbutils.widgets.get("schema")
spark.sql(f"USE CATALOG `{CATALOG}`")
spark.sql(f"USE SCHEMA `{SCHEMA}`")
spark.sql("SET TIME ZONE 'GMT'")   # all days are GMT (agreed with Fusion)
for t in ["ref_severity_map", "ref_exclusions"]:
    if not spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.{t}") or (t == "ref_exclusions" and "rule_id" not in [f.name for f in spark.table(t).schema]):
        raise Exception(f"Rule table {t} missing or out of date - run 01_reference_tables first")
dbutils.widgets.dropdown("mode", "refresh", ["backfill", "refresh", "daily"], "Mode")
dbutils.widgets.text("backfill_days", "90", "Backfill days")   # 3 months, agreed with Fusion
MODE = dbutils.widgets.get("mode")
BACKFILL_DAYS = int(dbutils.widgets.get("backfill_days"))
print(f"{CATALOG}.{SCHEMA} | mode = {MODE}")

# COMMAND ----------

# unified_incident_v5, window as a parameter (__WINDOW__ is replaced below)
# raw string: keeps the backslash escapes in the CTPS JSON paths intact
UNIFIED_SQL = r"""
-- =====================================================================
-- Fusion ROC - Unified incident layer (last 24h)          v5 - 3 Dec 2026
--
-- Changes in v5 (rules framework):
--   F. Insider noise filters read from ref_exclusions (rule_type 'description_pattern').
--      Same patterns, same case-sensitive LIKE; rows with no description are still excluded.
--      Switch a pattern on/off or add one in ref_exclusions - no code change.
--
-- Changes in v4 (agreed with Fusion team, 2 Dec):
--   D. Insider noise filters: typo fixed ('%Data Exfiltration - Rule%')
--      and '%Fusion%' (capital F) added next to '%fusion%'
--   E. DBR_Closed: cases missing from pc_scb_mdbn_work are kept
--      -> LEFT JOIN; risk rating and referral fields stay NULL
--
-- Changes in v3 (agreed with Fusion team):
--   A. DBR_Closed: dbr_business_impacted_view is a filter only
--      -> JOIN replaced by EXISTS (no duplicate rows)
--   B. DBR_Closed: cases without a completed CFCC review are kept
--      -> t_agg is now a LEFT JOIN; assessment fields stay NULL
--         (NULL = no breach assessed, but the case is still counted)
--   C. Insider dates: two new columns added to every slice
--      logged_date       = when the record was created in the source system
--      source_updated_at = last update in the source (used by the history load)
--      Insider_Open now selects on created_on, so late-logged cases are caught
--      and the slice matches Insider DEFCON (which also uses created_on).
--      incident_date still holds the event time, unchanged.
--
-- Earlier changes (v2): column order aligned in all 9 slices; straight
-- quotes; CTPS get_json_object paths re-escaped.
--
-- Plain UNION ALL is positional: keep the column order identical in
-- every slice. Column order (29):
--   incident_id, domain, incident_date, closed_at, status, analysis_outcome,
--   initial_severity, TP_classification, final_severity, country,
--   short_description, causes, action_taken, third_party_type,
--   impacted_third_party, threat_actors, incident_type, incident_type_detail,
--   incident_detail, detective_controls, preventive_controls, referredby,
--   referenceid, client_confidentiality_breach, privacy_breach,
--   close_notes, escalated_to_CISO, logged_date, source_updated_at
-- =====================================================================

-- ---------------------------------------------------------------------
-- 1. CDC_Open
-- ---------------------------------------------------------------------
SELECT
  number                                          AS incident_id,
  'CDC_Open'                                      AS domain,
  u_event_generation_time                         AS incident_date,
  u_incident_resolution_time                      AS closed_at,
  state                                           AS status,
  u_incident_analysis_outcome                     AS analysis_outcome,
  u_event_severity                                AS initial_severity,
  original_value:u_true_positive_classification   AS TP_classification,
  split(sys_tags, ',')[1]                         AS final_severity,
  user_country                                    AS country,
  short_description                               AS short_description,
  CAST(NULL AS STRING)                            AS causes,
  CAST(NULL AS STRING)                            AS action_taken,
  CAST(NULL AS STRING)                            AS third_party_type,
  CAST(NULL AS STRING)                            AS impacted_third_party,
  CAST(NULL AS STRING)                            AS threat_actors,
  category                                        AS incident_type,
  subcategory                                     AS incident_type_detail,
  u_analyst_summary                               AS incident_detail,
  u_detective_controls                            AS detective_controls,
  u_preventive_controls                           AS preventive_controls,
  CAST(NULL AS STRING)                            AS referredby,
  CAST(NULL AS STRING)                            AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CASE WHEN security_tags LIKE '%Escalated to CISO%' THEN 'yes' ELSE 'no' END
                                                  AS escalated_to_CISO,
  CAST(sys_created_on AS TIMESTAMP)               AS logged_date,
  CAST(sys_updated_on AS TIMESTAMP)               AS source_updated_at
FROM snow_latest_incident
WHERE u_tenant = 'CDC'
  AND state NOT IN ('Cancelled', 'Closed')
  AND sys_tags LIKE 'null%'
  AND u_event_generation_time >= current_timestamp() - INTERVAL __WINDOW__

UNION ALL

-- ---------------------------------------------------------------------
-- 2. CDC_Closed
-- ---------------------------------------------------------------------
SELECT
  number                                          AS incident_id,
  'CDC_Closed'                                    AS domain,
  u_event_generation_time                         AS incident_date,
  u_incident_resolution_time                      AS closed_at,
  state                                           AS status,
  u_incident_analysis_outcome                     AS analysis_outcome,
  u_event_severity                                AS initial_severity,
  original_value:u_true_positive_classification   AS TP_classification,
  split(sys_tags, ',')[1]::string                 AS final_severity,
  user_country                                    AS country,
  short_description                               AS short_description,
  CAST(NULL AS STRING)                            AS causes,
  CAST(NULL AS STRING)                            AS action_taken,
  CAST(NULL AS STRING)                            AS third_party_type,
  CAST(NULL AS STRING)                            AS impacted_third_party,
  CAST(NULL AS STRING)                            AS threat_actors,
  category                                        AS incident_type,
  subcategory                                     AS incident_type_detail,
  u_analyst_summary                               AS incident_detail,
  u_detective_controls                            AS detective_controls,
  u_preventive_controls                           AS preventive_controls,
  CAST(NULL AS STRING)                            AS referredby,
  CAST(NULL AS STRING)                            AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CASE WHEN security_tags LIKE '%Escalated to CISO%' THEN 'yes' ELSE 'no' END
                                                  AS escalated_to_CISO,
  CAST(sys_created_on AS TIMESTAMP)               AS logged_date,
  CAST(sys_updated_on AS TIMESTAMP)               AS source_updated_at
FROM snow_latest_incident
WHERE u_tenant = 'CDC'
  AND state IN ('Review', 'Closed')
  AND sys_tags LIKE 'null%'
  AND category IN ('Social', 'Misuse', 'Malware', 'Hacking', 'Error')
  AND u_incident_analysis_outcome = 'True Positive'
  AND u_incident_resolution_time >= current_timestamp() - INTERVAL __WINDOW__

UNION ALL

-- ---------------------------------------------------------------------
-- 3. DBR_Open
-- ---------------------------------------------------------------------
SELECT
  INCIDENTID                                      AS incident_id,
  'DBR_Open'                                      AS domain,
  u_incsubmitteddatetime                          AS incident_date,
  closed_at                                       AS closed_at,
  state                                           AS status,
  CAST(NULL AS STRING)                            AS analysis_outcome,
  u_view_as_intial_business_impact_risk_assesment AS initial_severity,
  CAST(NULL AS STRING)                            AS TP_classification,
  CAST(NULL AS STRING)                            AS final_severity,
  concat_ws(',', u_data_breached_country)         AS country,
  short_description                               AS short_description,
  concat_ws(',', u_who_what_caused_databreach)    AS causes,
  concat_ws(',', u_action_taken)                  AS action_taken,
  CAST(NULL AS STRING)                            AS third_party_type,
  CAST(NULL AS STRING)                            AS impacted_third_party,
  CAST(NULL AS STRING)                            AS threat_actors,
  concat_ws(',', u_main_trigger_of_incident)      AS incident_type,
  u_data_breach_occur_event_type                  AS incident_type_detail,
  u_incident_detailed_information                 AS incident_detail,
  CAST(NULL AS STRING)                            AS detective_controls,
  CAST(NULL AS STRING)                            AS preventive_controls,
  CAST(NULL AS STRING)                            AS referredby,
  u_insert_dlp_number                             AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CAST(NULL AS STRING)                            AS escalated_to_CISO,
  CAST(sys_created_on AS TIMESTAMP)               AS logged_date,
  CAST(sys_updated_on AS TIMESTAMP)               AS source_updated_at
FROM snow_latest_record_parsed_view
WHERE u_incsubmitteddatetime >= current_timestamp() - INTERVAL __WINDOW__
  AND state NOT IN ('Resolved-Cancelled - A', 'Resolved- Cancelled - D', 'Resolved- Cancelled - R')

UNION ALL

-- ---------------------------------------------------------------------
-- 4. DBR_Closed   (v3: EXISTS filter + LEFT JOIN on CFCC tasks; v4: LEFT JOIN on case work)
-- ---------------------------------------------------------------------
SELECT
  v.INCIDENTID                                    AS incident_id,
  'DBR_Closed'                                    AS domain,
  u_incsubmitteddatetime                          AS incident_date,
  v.closed_at                                     AS closed_at,
  v.state                                         AS status,
  CAST(NULL AS STRING)                            AS analysis_outcome,
  u_view_as_intial_business_impact_risk_assesment AS initial_severity,
  CAST(NULL AS STRING)                            AS TP_classification,
  w.BIZRISKRATING                                 AS final_severity,
  concat_ws(',', u_data_breached_country)         AS country,
  short_description                               AS short_description,
  concat_ws(',', u_who_what_caused_databreach)    AS causes,
  concat_ws(',', u_action_taken)                  AS action_taken,
  CAST(NULL AS STRING)                            AS third_party_type,
  CAST(NULL AS STRING)                            AS impacted_third_party,
  CAST(NULL AS STRING)                            AS threat_actors,
  concat_ws(',', u_main_trigger_of_incident)      AS incident_type,
  u_data_breach_occur_event_type                  AS incident_type_detail,
  u_incident_detailed_information                 AS incident_detail,
  CAST(NULL AS STRING)                            AS detective_controls,
  CAST(NULL AS STRING)                            AS preventive_controls,
  w.REFERREDBY                                    AS referredby,
  w.REFERENCEID                                   AS referenceid,
  t_agg.u_assessment                              AS client_confidentiality_breach,
  t_agg.u_assessment_privacy                      AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CAST(NULL AS STRING)                            AS escalated_to_CISO,
  CAST(v.sys_created_on AS TIMESTAMP)             AS logged_date,
  CAST(v.sys_updated_on AS TIMESTAMP)             AS source_updated_at
FROM snow_latest_record_parsed_view v
LEFT JOIN pc_scb_mdbn_work w        -- v4: keep cases missing from case work (rating / referral NULL)
  ON v.INCIDENTID = w.PYID
LEFT JOIN (                          -- v3: LEFT JOIN keeps cases without a completed CFCC review
  SELECT
    INCIDENTID,
    string_agg(u_assessment, ',')         AS u_assessment,
    string_agg(u_assessment_privacy, ',') AS u_assessment_privacy
  FROM snow_dbr_tasks
  WHERE state = 'Completed'
    AND u_review_task_type = 'cfcc'
  GROUP BY INCIDENTID
) t_agg
  ON v.INCIDENTID = t_agg.INCIDENTID
WHERE v.closed_at >= current_timestamp() - INTERVAL __WINDOW__
  AND v.state = 'Resolved-Closed'
  AND EXISTS (                        -- v3: business-impacted view used as a filter only
        SELECT 1
        FROM dbr_business_impacted_view b
        WHERE b.INCIDENTID = v.INCIDENTID
      )

UNION ALL

-- ---------------------------------------------------------------------
-- 5. Insider_Open   (v3: selects on created_on to catch late-logged cases)
-- ---------------------------------------------------------------------
SELECT
  id                                              AS incident_id,
  'Insider_Open'                                  AS domain,
  event_generation_time                           AS incident_date,
  closed_at                                       AS closed_at,
  state                                           AS status,
  incident_analysis_outcome                       AS analysis_outcome,
  original_value:u_insider_assessment_of_gram     AS initial_severity,
  CAST(NULL AS STRING)                            AS TP_classification,
  CAST(NULL AS STRING)                            AS final_severity,
  impacted_country                                AS country,
  short_description                               AS short_description,
  CAST(NULL AS STRING)                            AS causes,
  original_value:u_actions_taken_by_insider       AS action_taken,
  CAST(NULL AS STRING)                            AS third_party_type,
  CAST(NULL AS STRING)                            AS impacted_third_party,
  CAST(NULL AS STRING)                            AS threat_actors,
  original_value:u_insider_incident_categories    AS incident_type,
  subcategory                                     AS incident_type_detail,
  secure_notes                                    AS incident_detail,
  CAST(NULL AS STRING)                            AS detective_controls,
  CAST(NULL AS STRING)                            AS preventive_controls,
  contact_type                                    AS referredby,
  original_value:u_source_incident_id             AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CAST(NULL AS STRING)                            AS escalated_to_CISO,
  CAST(created_on AS TIMESTAMP)                   AS logged_date,
  CAST(sys_updated_on AS TIMESTAMP)               AS source_updated_at
FROM rpt_intr_incidents
WHERE short_description IS NOT NULL
  AND NOT EXISTS (                                   -- v5: noise filters live in ref_exclusions (switch on/off there)
        SELECT 1 FROM ref_exclusions x
        WHERE x.active AND x.domain_group = 'Insider' AND x.rule_type = 'description_pattern'
          AND short_description LIKE x.pattern)
  AND state NOT IN ('Closed', 'Cancelled')
  AND created_on >= current_timestamp() - INTERVAL __WINDOW__   -- v3: logged in last 24h (was event_generation_time)

UNION ALL

-- ---------------------------------------------------------------------
-- 6. Insider_Closed   (FIXED: close_notes now before escalated_to_CISO)
-- ---------------------------------------------------------------------
SELECT
  id                                              AS incident_id,
  'Insider_Closed'                                AS domain,
  event_generation_time                           AS incident_date,
  closed_at                                       AS closed_at,
  state                                           AS status,
  incident_analysis_outcome                       AS analysis_outcome,
  original_value:u_insider_assessment_of_gram     AS initial_severity,
  CAST(NULL AS STRING)                            AS TP_classification,
  original_value:u_insider_assessment_of_gram     AS final_severity,
  impacted_country                                AS country,
  short_description                               AS short_description,
  CAST(NULL AS STRING)                            AS causes,
  original_value:u_actions_taken_by_insider       AS action_taken,
  CAST(NULL AS STRING)                            AS third_party_type,
  CAST(NULL AS STRING)                            AS impacted_third_party,
  CAST(NULL AS STRING)                            AS threat_actors,
  original_value:u_insider_incident_categories    AS incident_type,
  subcategory                                     AS incident_type_detail,
  secure_notes                                    AS incident_detail,
  CAST(NULL AS STRING)                            AS detective_controls,
  CAST(NULL AS STRING)                            AS preventive_controls,
  contact_type                                    AS referredby,
  original_value:u_source_incident_id             AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  original_value:close_notes                      AS close_notes,
  CAST(NULL AS STRING)                            AS escalated_to_CISO,
  CAST(created_on AS TIMESTAMP)                   AS logged_date,
  CAST(sys_updated_on AS TIMESTAMP)               AS source_updated_at
FROM rpt_intr_incidents
WHERE short_description IS NOT NULL
  AND NOT EXISTS (                                   -- v5: noise filters live in ref_exclusions (switch on/off there)
        SELECT 1 FROM ref_exclusions x
        WHERE x.active AND x.domain_group = 'Insider' AND x.rule_type = 'description_pattern'
          AND short_description LIKE x.pattern)
  AND state = 'Closed'
  AND closed_at >= current_timestamp() - INTERVAL __WINDOW__

UNION ALL

-- ---------------------------------------------------------------------
-- 7. CTPS_Open   (FIXED: column order)
-- ---------------------------------------------------------------------
SELECT
  id                                              AS incident_id,
  'CTPS_Open'                                     AS domain,
  event_generation_time                           AS incident_date,
  closed_at                                       AS closed_at,
  state                                           AS status,
  incident_analysis_outcome                       AS analysis_outcome,
  event_severity                                  AS initial_severity,
  CAST(NULL AS STRING)                            AS TP_classification,
  event_severity                                  AS final_severity,
  impacted_country                                AS country,
  short_description                               AS short_description,
  CAST(NULL AS STRING)                            AS causes,
  CAST(NULL AS STRING)                            AS action_taken,
  get_json_object(original_value, '$[\'u_ctpi_data.u_third_party_identified\']')
                                                  AS third_party_type,
  get_json_object(original_value, '$[\'u_ctpi_data.u_impacted_third_party\']')
                                                  AS impacted_third_party,
  get_json_object(original_value, '$[\'u_ctpi_data.u_threat_actor_name_threat_actor_details\']')
                                                  AS threat_actors,
  subcategory                                     AS incident_type,
  CAST(NULL AS STRING)                            AS incident_type_detail,
  CAST(NULL AS STRING)                            AS incident_detail,
  CAST(NULL AS STRING)                            AS detective_controls,
  CAST(NULL AS STRING)                            AS preventive_controls,
  CAST(NULL AS STRING)                            AS referredby,
  CAST(NULL AS STRING)                            AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CAST(NULL AS STRING)                            AS escalated_to_CISO,
  CAST(created_on AS TIMESTAMP)                   AS logged_date,
  CAST(sys_updated_on AS TIMESTAMP)               AS source_updated_at
FROM rpt_ctpi_incidents
WHERE state NOT IN ('Cancelled', 'Closed')
  AND event_generation_time >= current_timestamp() - INTERVAL __WINDOW__

UNION ALL

-- ---------------------------------------------------------------------
-- 8. CTPS_Closed   (FIXED: column order)
-- ---------------------------------------------------------------------
SELECT
  id                                              AS incident_id,
  'CTPS_Closed'                                   AS domain,
  event_generation_time                           AS incident_date,
  closed_at                                       AS closed_at,
  state                                           AS status,
  incident_analysis_outcome                       AS analysis_outcome,
  event_severity                                  AS initial_severity,
  CAST(NULL AS STRING)                            AS TP_classification,
  event_severity                                  AS final_severity,
  impacted_country                                AS country,
  short_description                               AS short_description,
  CAST(NULL AS STRING)                            AS causes,
  CAST(NULL AS STRING)                            AS action_taken,
  get_json_object(original_value, '$[\'u_ctpi_data.u_third_party_identified\']')
                                                  AS third_party_type,
  get_json_object(original_value, '$[\'u_ctpi_data.u_impacted_third_party\']')
                                                  AS impacted_third_party,
  get_json_object(original_value, '$[\'u_ctpi_data.u_threat_actor_name_threat_actor_details\']')
                                                  AS threat_actors,
  subcategory                                     AS incident_type,
  CAST(NULL AS STRING)                            AS incident_type_detail,
  CAST(NULL AS STRING)                            AS incident_detail,
  CAST(NULL AS STRING)                            AS detective_controls,
  CAST(NULL AS STRING)                            AS preventive_controls,
  CAST(NULL AS STRING)                            AS referredby,
  CAST(NULL AS STRING)                            AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CAST(NULL AS STRING)                            AS escalated_to_CISO,
  CAST(created_on AS TIMESTAMP)                   AS logged_date,
  CAST(sys_updated_on AS TIMESTAMP)               AS source_updated_at
FROM rpt_ctpi_incidents
WHERE state = 'Closed'
  AND closed_at >= current_timestamp() - INTERVAL __WINDOW__

UNION ALL

-- ---------------------------------------------------------------------
-- 9. DLP_Closed   (FIXED: column order)
-- ---------------------------------------------------------------------
SELECT
  case_id                                         AS incident_id,
  'DLP_Closed'                                    AS domain,
  date_escalated                                  AS incident_date,
  a.closed_at                                     AS closed_at,
  status                                          AS status,
  resolution                                      AS analysis_outcome,
  CAST(NULL AS STRING)                            AS initial_severity,
  CAST(NULL AS STRING)                            AS TP_classification,
  grade_or_rating                                 AS final_severity,
  b.location_country                              AS country,
  CAST(NULL AS STRING)                            AS short_description,
  CAST(NULL AS STRING)                            AS causes,
  a.original_value:u_remedial_action              AS action_taken,
  CAST(NULL AS STRING)                            AS third_party_type,
  CAST(NULL AS STRING)                            AS impacted_third_party,
  CAST(NULL AS STRING)                            AS threat_actors,
  incident_trigger                                AS incident_type,
  CAST(NULL AS STRING)                            AS incident_type_detail,
  a.original_value:u_first_response_from_lm       AS incident_detail,
  CAST(NULL AS STRING)                            AS detective_controls,
  CAST(NULL AS STRING)                            AS preventive_controls,
  'DBR'                                           AS referredby,
  data_breach_incident                            AS referenceid,
  CAST(NULL AS STRING)                            AS client_confidentiality_breach,
  CAST(NULL AS STRING)                            AS privacy_breach,
  CAST(NULL AS STRING)                            AS close_notes,
  CAST(NULL AS STRING)                            AS escalated_to_CISO,
  CAST(a.created_at AS TIMESTAMP)                 AS logged_date,
  CAST(a.updated_at AS TIMESTAMP)                 AS source_updated_at
FROM rpt_dlp_actions a
JOIN rpt_dlp_incidents b
  ON a.event_id = b.id
WHERE a.closed_at >= current_timestamp() - INTERVAL __WINDOW__
  AND grade_or_rating != 'Non-Event'
  AND status = 'Resolved'
"""

PROOFPOINT_Q = """
WITH ProofPoint AS (
  SELECT
    ingestion_date,
    CAST(Incident_date_time AS TIMESTAMP) AS Incident_Date_Time,
    incident_id AS Incident_ID,
    CASE
      WHEN lower(Severity) LIKE '%high%' THEN 'High'
      WHEN lower(Severity) NOT LIKE '%high%' AND lower(Severity) LIKE '%med%' THEN 'Medium'
      WHEN lower(Severity) NOT LIKE '%high%' AND lower(Severity) NOT LIKE '%med%' AND lower(Severity) LIKE '%low%' THEN 'Low'
      ELSE 'Low'
    END AS severity
  FROM proofpoint_dlp
  WHERE ingestion_date >= date_sub(current_date(), __PP_INGEST_DAYS__)
    AND CAST(Incident_date_time AS TIMESTAMP) >= current_timestamp() - INTERVAL __WINDOW__
    AND Quarantine_Folder = 'SC-DLP'
)
SELECT DISTINCT Incident_ID, severity, Incident_Date_Time
FROM ProofPoint
"""

WATCHTOWR_HUNTS_Q = r"""
SELECT *,
  coalesce(
    nullif(regexp_extract(title, '(CVE[^)\s]*)', 1), ''),
    regexp_extract(title, '\\(([^)]+)\\)', 1)
  ) AS CVE,
  CASE WHEN total_findings > 0 OR total_assets > 0 THEN 'Impacted' ELSE 'No Impact' END AS impact
FROM watchtowr_hunts
QUALIFY row_number() OVER (PARTITION BY id ORDER BY ingestion_date DESC) = 1
"""

WATCHTOWR_FINDINGS_Q = """
SELECT *
FROM (
  SELECT *, element_at(tags, 1).id AS tag_id, element_at(tags, 1).name AS tag_name,
    row_number() OVER (PARTITION BY id ORDER BY ingestion_timestamp DESC) AS rn
  FROM watchtowr_findings
)
WHERE rn = 1
"""

def unified(window):
    return UNIFIED_SQL.replace("__WINDOW__", window)

def proofpoint(window, ingest_days):
    return PROOFPOINT_Q.replace("__WINDOW__", window).replace("__PP_INGEST_DAYS__", str(ingest_days))

# Persist the 24h logic once, as a view (the deployable form of unified_incident_v5)
spark.sql("CREATE OR REPLACE VIEW v_unified_incident_24h COMMENT 'unified_incident_v5 - last 24h (source logic)' AS " + unified("24 HOURS"))
print("view v_unified_incident_24h ready")

# COMMAND ----------

COLS = ['incident_id', 'domain', 'incident_date', 'closed_at', 'status', 'analysis_outcome', 'initial_severity', 'TP_classification', 'final_severity', 'country', 'short_description', 'causes', 'action_taken', 'third_party_type', 'impacted_third_party', 'threat_actors', 'incident_type', 'incident_type_detail', 'incident_detail', 'detective_controls', 'preventive_controls', 'referredby', 'referenceid', 'client_confidentiality_breach', 'privacy_breach', 'close_notes', 'escalated_to_CISO', 'logged_date', 'source_updated_at']

def keyed(source_sql):
    """Add keys and labels to the unified rows and keep one row per incident (Closed wins, then latest update)."""
    return f"""
    SELECT
      concat(split(u.domain, '_')[0], '|', u.incident_id)  AS incident_key,
      split(u.domain, '_')[0]                              AS domain_group,
      split(u.domain, '_')[1]                              AS lifecycle,
      u.incident_id,
      u.domain,
      try_cast(u.incident_date AS TIMESTAMP) AS incident_date,
      try_cast(u.closed_at AS TIMESTAMP) AS closed_at,
      u.status,
      u.analysis_outcome,
      u.initial_severity,
      u.TP_classification,
      u.final_severity,
      u.country,
      u.short_description,
      u.causes,
      u.action_taken,
      u.third_party_type,
      u.impacted_third_party,
      u.threat_actors,
      u.incident_type,
      u.incident_type_detail,
      u.incident_detail,
      u.detective_controls,
      u.preventive_controls,
      u.referredby,
      u.referenceid,
      u.client_confidentiality_breach,
      u.privacy_breach,
      u.close_notes,
      u.escalated_to_CISO,
      u.logged_date,
      u.source_updated_at,
      coalesce(m.severity_norm, 'Unknown')                 AS severity_norm,
      m.severity_rank,
      current_timestamp()                                  AS first_seen_at,
      current_timestamp()                                  AS refreshed_at,
      false                                                AS is_reconciled
    FROM ({source_sql}) u
    LEFT JOIN ref_severity_map m
      ON m.domain_group = split(u.domain, '_')[0]
     AND m.raw_value = trim(coalesce(u.final_severity, u.initial_severity))
    WHERE u.incident_id IS NOT NULL
    QUALIFY row_number() OVER (
      PARTITION BY concat(split(u.domain, '_')[0], '|', u.incident_id)
      ORDER BY CASE WHEN split(u.domain, '_')[1] = 'Closed' THEN 0 ELSE 1 END,
               u.source_updated_at DESC NULLS LAST) = 1
    """

UPDATABLE = [c for c in ["lifecycle"] + COLS + ["severity_norm", "severity_rank", "refreshed_at", "is_reconciled"]]

def merge_incidents(window):
    set_clause = ",\n        ".join(f"t.{c} = s.{c}" for c in UPDATABLE)
    spark.sql(f"""
    MERGE INTO silver_unified_incident t
    USING ({keyed(unified(window))}) s
    ON t.incident_key = s.incident_key
    WHEN MATCHED AND NOT (t.lifecycle IN ('Closed', 'Cancelled') AND s.lifecycle = 'Open') THEN UPDATE SET
        {set_clause}
    WHEN NOT MATCHED THEN INSERT *
    """)

def merge_proofpoint(window, ingest_days):
    spark.sql(f"""
    MERGE INTO silver_proofpoint_alert t
    USING (
      SELECT Incident_ID, severity, Incident_Date_Time,
             current_timestamp() AS first_seen_at, current_timestamp() AS refreshed_at
      FROM ({proofpoint(window, ingest_days)})
      QUALIFY row_number() OVER (PARTITION BY Incident_ID ORDER BY Incident_Date_Time DESC) = 1
    ) s
    ON t.Incident_ID = s.Incident_ID
    WHEN MATCHED THEN UPDATE SET t.severity = s.severity, t.Incident_Date_Time = s.Incident_Date_Time, t.refreshed_at = s.refreshed_at
    WHEN NOT MATCHED THEN INSERT *
    """)

def rebuild_easm():
    # The source queries already return the latest snapshot per id over all history
    spark.sql("CREATE OR REPLACE TABLE silver_easm_hunts COMMENT 'watchTowr hunts, latest snapshot per id (source query)' AS " + WATCHTOWR_HUNTS_Q)
    spark.sql("CREATE OR REPLACE TABLE silver_easm_findings COMMENT 'watchTowr findings, latest snapshot per id (source query)' AS " + WATCHTOWR_FINDINGS_Q)

# COMMAND ----------

def reconcile():
    """Open rows whose source record is now closed or cancelled, but which never reached a Closed slice
    (e.g. CDC closed as False Positive, anything Cancelled). Business rules are untouched: rows are flagged is_reconciled."""
    spark.sql("""
    MERGE INTO silver_unified_incident t
    USING (
      SELECT dg, id, state, upd FROM (
        SELECT 'CDC' AS dg, number AS id, state, CAST(sys_updated_on AS TIMESTAMP) AS upd FROM snow_latest_incident WHERE u_tenant = 'CDC'
        UNION ALL SELECT 'DBR', INCIDENTID, state, CAST(sys_updated_on AS TIMESTAMP) FROM snow_latest_record_parsed_view
        UNION ALL SELECT 'Insider', id, state, CAST(sys_updated_on AS TIMESTAMP) FROM rpt_intr_incidents
        UNION ALL SELECT 'CTPS', id, state, CAST(sys_updated_on AS TIMESTAMP) FROM rpt_ctpi_incidents
      )
      WHERE state IN ('Closed', 'Cancelled') OR state LIKE 'Resolved%'
      QUALIFY row_number() OVER (PARTITION BY dg, id ORDER BY upd DESC NULLS LAST) = 1
    ) s
    ON t.incident_key = concat(s.dg, '|', s.id) AND t.lifecycle = 'Open'
    WHEN MATCHED THEN UPDATE SET
      t.status            = s.state,
      t.lifecycle         = CASE WHEN lower(s.state) LIKE '%cancel%' THEN 'Cancelled' ELSE 'Closed' END,
      t.closed_at         = coalesce(t.closed_at, s.upd),
      t.source_updated_at = s.upd,
      t.is_reconciled     = true,
      t.refreshed_at      = current_timestamp()
    """)

SNAPSHOT_COLS = "incident_key, domain_group, lifecycle, status, severity_norm, country, incident_date, logged_date, closed_at, is_reconciled"

def snapshot_today():
    spark.sql("DELETE FROM silver_incident_daily_snapshot WHERE snapshot_date = current_date()")
    spark.sql(f"INSERT INTO silver_incident_daily_snapshot SELECT current_date() AS snapshot_date, {SNAPSHOT_COLS} FROM silver_unified_incident")

def rebuild_snapshots(days):
    """Approximate history for backfill: state of each incident as at the end of each day."""
    spark.sql(f"""
    CREATE OR REPLACE TABLE silver_incident_daily_snapshot
    COMMENT 'One row per incident per day: state as at end of day (backfilled days are reconstructed)'
    AS
    WITH days AS (SELECT explode(sequence(date_sub(current_date(), {days}), current_date())) AS snapshot_date),
    inc AS (
      SELECT *, coalesce(logged_date, incident_date) AS start_ts,
             coalesce(closed_at, CASE WHEN lifecycle <> 'Open' THEN source_updated_at END) AS end_ts
      FROM silver_unified_incident
    )
    SELECT d.snapshot_date, i.incident_key, i.domain_group,
           CASE WHEN i.end_ts IS NOT NULL AND i.end_ts < date_add(d.snapshot_date, 1) THEN i.lifecycle ELSE 'Open' END AS lifecycle,
           i.status, i.severity_norm, i.country, i.incident_date, i.logged_date, i.closed_at, i.is_reconciled
    FROM days d JOIN inc i ON i.start_ts < date_add(d.snapshot_date, 1)
    WHERE i.end_ts IS NULL OR i.end_ts >= d.snapshot_date
    """)

# COMMAND ----------

def dq_checks():
    """Fail the run loudly if the data breaks an expectation."""
    q = lambda sql: spark.sql(sql).collect()[0][0]
    problems = []
    bad_ciso = q("SELECT count(*) FROM silver_unified_incident WHERE escalated_to_CISO IS NOT NULL AND escalated_to_CISO NOT IN ('yes','no')")
    if bad_ciso: problems.append(f"{bad_ciso} rows with unexpected escalated_to_CISO values (column drift?)")
    dup = q("SELECT count(*) - count(DISTINCT incident_key) FROM silver_unified_incident")
    if dup: problems.append(f"{dup} duplicate incident_key rows")
    unknown = q("SELECT count(*) FROM silver_unified_incident WHERE severity_norm = 'Unknown' AND coalesce(final_severity, initial_severity) IS NOT NULL")
    if unknown: print(f"note: {unknown} rows have a severity value missing from ref_severity_map")
    for dg in ["CDC", "DBR", "Insider", "CTPS", "DLP"]:
        if q(f"SELECT count(*) FROM silver_unified_incident WHERE domain_group = '{dg}'") == 0:
            problems.append(f"no rows for {dg}")
    if problems:
        raise Exception("Data quality checks failed: " + "; ".join(problems))
    print("data quality checks passed")

# COMMAND ----------

# First run: if the Silver tables do not exist yet, a refresh/daily run switches to backfill automatically
if MODE != "backfill" and not spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.silver_unified_incident"):
    print(f"silver_unified_incident not found - running backfill ({BACKFILL_DAYS} days) instead of {MODE}")
    MODE = "backfill"

if MODE == "backfill":
    w = f"{BACKFILL_DAYS} DAYS"
    spark.sql(f"""
      CREATE OR REPLACE TABLE silver_unified_incident
      COMMENT 'One row per incident (latest state). Built from unified_incident_v5 + history MERGE.'
      TBLPROPERTIES (delta.enableChangeDataFeed = true)
      AS {keyed(unified(w))}
    """)
    spark.sql("ALTER TABLE silver_unified_incident ALTER COLUMN incident_key SET NOT NULL")
    try:
        spark.sql("ALTER TABLE silver_unified_incident ADD CONSTRAINT pk_silver_unified_incident PRIMARY KEY (incident_key)")
    except Exception as e:
        print("primary key not added (informational only):", str(e)[:120])
    spark.sql(f"""
      CREATE OR REPLACE TABLE silver_proofpoint_alert
      COMMENT 'Proofpoint SC-DLP alerts, one row per Incident_ID (source query + history MERGE)'
      AS SELECT Incident_ID, severity, Incident_Date_Time,
                current_timestamp() AS first_seen_at, current_timestamp() AS refreshed_at
         FROM ({proofpoint(w, BACKFILL_DAYS + 2)})
         QUALIFY row_number() OVER (PARTITION BY Incident_ID ORDER BY Incident_Date_Time DESC) = 1
    """)
    reconcile()
    rebuild_snapshots(BACKFILL_DAYS)
    rebuild_easm()

elif MODE == "refresh":
    merge_incidents("24 HOURS")
    merge_proofpoint("24 HOURS", 2)
    rebuild_easm()

elif MODE == "daily":
    merge_incidents("7 DAYS")      # sweep: catches cases logged late or updated since the last refresh
    merge_proofpoint("7 DAYS", 9)
    reconcile()
    snapshot_today()
    rebuild_easm()

dq_checks()

# COMMAND ----------

display(spark.sql("""
  SELECT domain_group, lifecycle, count(*) AS incidents, sum(CAST(is_reconciled AS INT)) AS reconciled,
         max(refreshed_at) AS last_refreshed
  FROM silver_unified_incident GROUP BY ALL ORDER BY domain_group, lifecycle
"""))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Scenario spot-checks (synthetic data)
# MAGIC Each row should show a count of 1 or more, except the duplicate check (0).

# COMMAND ----------

display(spark.sql("""
  SELECT 'S1  late-logged Insider case present as Open' AS check, count(*) AS n FROM silver_unified_incident
   WHERE domain_group = 'Insider' AND lifecycle = 'Open'
     AND logged_date >= current_timestamp() - INTERVAL 24 HOURS AND incident_date < current_timestamp() - INTERVAL 24 HOURS
  UNION ALL
  SELECT 'S2  DBR closed without CFCC review kept (assessment NULL)', count(*) FROM silver_unified_incident
   WHERE domain_group = 'DBR' AND lifecycle = 'Closed' AND NOT is_reconciled AND client_confidentiality_breach IS NULL
  UNION ALL
  SELECT 'S3  duplicate DBR incidents (expect 0)', count(*) - count(DISTINCT incident_id) FROM silver_unified_incident
   WHERE domain_group = 'DBR'
  UNION ALL
  SELECT 'S4  DBR closed case with no case-work row kept (rating NULL, v4)', count(*) FROM silver_unified_incident
   WHERE domain_group = 'DBR' AND lifecycle = 'Closed' AND NOT is_reconciled AND final_severity IS NULL
  UNION ALL
  SELECT 'S9  capital-F Fusion noise rows (expect 0, v4)', count(*) FROM silver_unified_incident
   WHERE domain_group = 'Insider' AND short_description LIKE '%Fusion%'
  UNION ALL
  SELECT 'S8  Insider closed rows with close_notes', count(*) FROM silver_unified_incident
   WHERE domain_group = 'Insider' AND close_notes IS NOT NULL
  UNION ALL
  SELECT 'S10 Insider cases reconciled to Cancelled', count(*) FROM silver_unified_incident
   WHERE domain_group = 'Insider' AND lifecycle = 'Cancelled' AND is_reconciled
  UNION ALL
  SELECT '--  DBR0016338 present', count(*) FROM silver_unified_incident WHERE incident_id = 'DBR0016338'
"""))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Schedule
# MAGIC Create one Lakeflow Job with this notebook and the `mode` parameter:
# MAGIC * **refresh** — every 15 minutes
# MAGIC * **daily** — 06:00 (before the DEFCON close and the 08:00 fact pack)
# MAGIC
# MAGIC Run **backfill** manually once, before turning the schedules on.
