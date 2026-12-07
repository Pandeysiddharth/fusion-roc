-- Table names are unqualified; the USE statements below set the catalog and schema.

USE CATALOG situational_awareness;
USE SCHEMA situational_awareness_schema;
SET TIME ZONE 'GMT';   -- 'today' / 'yesterday' are GMT (agreed with Fusion)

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
  AND u_event_generation_time >= current_timestamp() - INTERVAL 24 HOURS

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
  AND u_incident_resolution_time >= current_timestamp() - INTERVAL 24 HOURS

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
WHERE u_incsubmitteddatetime >= current_timestamp() - INTERVAL 24 HOURS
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
WHERE v.closed_at >= current_timestamp() - INTERVAL 24 HOURS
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
  AND created_on >= current_timestamp() - INTERVAL 24 HOURS   -- v3: logged in last 24h (was event_generation_time)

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
  AND closed_at >= current_timestamp() - INTERVAL 24 HOURS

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
  AND event_generation_time >= current_timestamp() - INTERVAL 24 HOURS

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
  AND closed_at >= current_timestamp() - INTERVAL 24 HOURS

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
WHERE a.closed_at >= current_timestamp() - INTERVAL 24 HOURS
  AND grade_or_rating != 'Non-Event'
  AND status = 'Resolved'
