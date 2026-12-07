# Databricks notebook source
# MAGIC %md
# MAGIC # Fusion ROC · Gold layer
# MAGIC
# MAGIC Business-ready tables for the dashboard, alerts, the 9 AM report and Genie.
# MAGIC
# MAGIC | Mode | Schedule | What it does |
# MAGIC |---|---|---|
# MAGIC | `live` | every 15 min, after Silver `refresh` | Runs DEFCON v5, appends today-so-far scores to `gold_defcon_live`, evaluates alert rules |
# MAGIC | `close` | 06:00 GMT, after Silver `daily` | Runs DEFCON v5, writes the finalised daily scores to `gold_defcon_daily`, evaluates alert rules |
# MAGIC | `facts` | 08:30 GMT | Builds the frozen JSON fact pack: yesterday (final) + today so far, in `gold_daily_facts` |
# MAGIC
# MAGIC **Tables:** `gold_defcon_live`, `gold_defcon_daily`, `gold_proofpoint_regulation_hourly`, `gold_alert_event`, `gold_alert_shadow` (test-mode rules), `rule_run_log`, `gold_daily_facts`, `gold_ai_commentary` (empty until the report step).  
# MAGIC All business rules are read from the rule tables managed in **01_reference_tables** (rules control panel): alert rules, exclusions, Fusion weights and domains, report settings.  
# MAGIC DEFCON logic is **defcon_v5** exactly (five domains incl. DLP) (it also refreshes the `*_DEFCON_30` tables). Bands: 4 = Baseline, >4–7 Elevated, >7–9 High, >9 Critical.

# COMMAND ----------

dbutils.widgets.text("catalog", "situational_awareness", "Catalog")
dbutils.widgets.text("schema", "situational_awareness_schema", "Schema")
dbutils.widgets.dropdown("mode", "live", ["live", "close", "facts"], "Mode")
CATALOG = dbutils.widgets.get("catalog")
SCHEMA  = dbutils.widgets.get("schema")
MODE    = dbutils.widgets.get("mode")
spark.sql(f"USE CATALOG `{CATALOG}`")
import json
spark.sql(f"USE SCHEMA `{SCHEMA}`")
spark.sql("SET TIME ZONE 'GMT'")   # today / yesterday are GMT (agreed with Fusion)
if not spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.silver_unified_incident"):
    raise Exception("Silver tables not found - run 02_silver_history (backfill) first")
print(f"{CATALOG}.{SCHEMA} | mode = {MODE}")

# COMMAND ----------

# defcon_v5 - six statements (CDC, DBR, Insider, CTPS, DLP, Fusion); each saves a *_DEFCON_30 table.
# v5 reads exclusions from ref_exclusions and Fusion weights / domain on-off / overrides from ref_weights.
DEFCON_SQL = [
r"""
-- =====================================================================
-- 1. CDC DEFCON
-- =====================================================================
CREATE OR REPLACE TABLE CDC_DEFCON_30 AS
WITH SeverityTrend AS (
  SELECT
    DATE(u_event_generation_time) AS event_date,
    count_if(contains(sys_tags, '5. Low')) as count_low,
    count_if(contains(sys_tags, '1. S@R')) as count_SAR,
    count_if(contains(sys_tags, '2. Critical')) as count_Critical,
    count_if(contains(sys_tags, '3. High')) as count_High,
    count_if(contains(sys_tags, '4. Medium')) as count_Medium,
    CASE
      WHEN count_if(contains(sys_tags, '2. Critical')) >= 1
           OR count_if(contains(sys_tags, '3. High')) >= 2
        THEN 50
      WHEN count_if(contains(sys_tags, '3. High')) >= 1
           OR (count_if(contains(sys_tags, '4. Medium')) >= 2 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
        THEN 45
      WHEN count_if(contains(sys_tags, '4. Medium')) >= 2
           OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
        THEN 21
      WHEN count_if(contains(sys_tags, '1. S@R')) >= 3
           OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 1)
        THEN 10
      ELSE 8
    END as score,
    CASE
      WHEN 
        (CASE
          WHEN count_if(contains(sys_tags, '2. Critical')) >= 1
               OR count_if(contains(sys_tags, '3. High')) >= 2
            THEN 50
          WHEN count_if(contains(sys_tags, '3. High')) >= 1
               OR (count_if(contains(sys_tags, '4. Medium')) >= 2 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
            THEN 45
          WHEN count_if(contains(sys_tags, '4. Medium')) >= 2
               OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
            THEN 21
          WHEN count_if(contains(sys_tags, '1. S@R')) >= 3
               OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 1)
            THEN 10
          ELSE 8
        END) IN (8, 10) THEN 2
      WHEN 
        (CASE
          WHEN count_if(contains(sys_tags, '2. Critical')) >= 1
               OR count_if(contains(sys_tags, '3. High')) >= 2
            THEN 50
          WHEN count_if(contains(sys_tags, '3. High')) >= 1
               OR (count_if(contains(sys_tags, '4. Medium')) >= 2 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
            THEN 45
          WHEN count_if(contains(sys_tags, '4. Medium')) >= 2
               OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
            THEN 21
          WHEN count_if(contains(sys_tags, '1. S@R')) >= 3
               OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 1)
            THEN 10
          ELSE 8
        END) = 21 THEN 21
      WHEN 
        (CASE
          WHEN count_if(contains(sys_tags, '2. Critical')) >= 1
               OR count_if(contains(sys_tags, '3. High')) >= 2
            THEN 50
          WHEN count_if(contains(sys_tags, '3. High')) >= 1
               OR (count_if(contains(sys_tags, '4. Medium')) >= 2 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
            THEN 45
          WHEN count_if(contains(sys_tags, '4. Medium')) >= 2
               OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 2)
            THEN 21
          WHEN count_if(contains(sys_tags, '1. S@R')) >= 3
               OR (count_if(contains(sys_tags, '4. Medium')) >= 1 AND count_if(contains(sys_tags, '1. S@R')) >= 1)
            THEN 10
          ELSE 8
        END) IN (45, 50) THEN 5
      ELSE 0
    END AS weightage
  FROM snow_latest_incident
  WHERE state != "Cancelled"
    AND sys_tags LIKE 'null%'
    AND category IN ("Social", "Malware", "Hacking", "Misuse", "Error")
    AND u_tenant = "CDC"
    AND u_incident_analysis_outcome = "True Positive"
    AND u_event_generation_time >= current_timestamp() - interval 30 days
  GROUP BY DATE(u_event_generation_time)
),
totalIncTrend AS (
  SELECT
    DATE(u_event_generation_time) AS event_date,
    COUNT(NUMBER) as totalInc,
    CASE
      WHEN COUNT(NUMBER) < 545 THEN 12
      WHEN COUNT(NUMBER) BETWEEN 545 AND 590 THEN 15
      WHEN COUNT(NUMBER) BETWEEN 591 AND 636 THEN 21
      WHEN COUNT(NUMBER) BETWEEN 637 AND 681 THEN 27
      WHEN COUNT(NUMBER) > 681 THEN 30
    END as score
  FROM snow_latest_incident
  WHERE state != "Cancelled"
    AND sys_tags LIKE 'null%'
    AND category IN ("Social", "Malware", "Hacking", "Misuse", "Error")
    AND u_tenant = "CDC"
    AND u_event_generation_time >= current_timestamp() - interval 30 days
  GROUP BY DATE(u_event_generation_time)
),
TPTrend AS (
  SELECT
    DATE(u_event_generation_time) AS event_date,
    COUNT(number) AS countOfTP,
    CASE
      WHEN COUNT(number) <= 20 THEN 12   -- v2: was < 20 (count of exactly 20 had no band)
      WHEN COUNT(number) = 21 THEN 15
      WHEN COUNT(number) = 22 THEN 21
      WHEN COUNT(number) = 23 THEN 27
      WHEN COUNT(number) >= 24 THEN 30
    END AS score
  FROM snow_latest_incident
  WHERE state != "Cancelled"
    AND u_incident_analysis_outcome = "True Positive"
    AND category IN ("Social", "Malware", "Hacking", "Misuse", "Error")
    AND sys_tags LIKE 'null%'
    AND u_tenant = "CDC"
    AND u_event_generation_time >= current_timestamp() - interval 30 days
  GROUP BY DATE(u_event_generation_time)
),
dates AS (
  SELECT DATE(u_event_generation_time) AS event_date
  FROM snow_latest_incident
  WHERE u_event_generation_time >= current_timestamp() - interval 30 days
  GROUP BY DATE(u_event_generation_time)
  UNION
  SELECT current_date() AS event_date
)
SELECT
  d.event_date,
  (COALESCE(s.score, 8) + COALESCE(t.score, 12) + COALESCE(p.score, 12)) / (6 + COALESCE(s.weightage, 2)) AS defcon_score,
  CASE
    WHEN s.score = 50 THEN 'Elevated due to >=1 critical incident OR >=2 high incidents'
    WHEN s.score = 45 THEN 'Elevated due to >=1 high incident OR 2 medium incidents and  >=2 S@R incidents'
    WHEN t.score = 30 THEN 'Elevated due to high total incident volume (>681)'
    WHEN t.score = 27 THEN 'Elevated due to high total incident volume (637 - 681)'
    WHEN t.score = 21 THEN 'Elevated due to high total incident volume (591 - 636)'
    WHEN t.score = 15 THEN 'Elevated due to high total incident volume (545 - 590)'
    WHEN p.score = 30 THEN 'Elevated due to high number of True Positive incidents (>=24)'
    WHEN p.score = 27 THEN 'Elevated due to high number of True Positive incidents (23)'
    WHEN p.score = 21 THEN 'Elevated due to high number of True Positive incidents (22)'
    WHEN p.score = 15 THEN 'Elevated due to high number of True Positive incidents (21)'
    WHEN s.score = 21 THEN 'Elevated due to >=2 medium incidents OR 1 medium and  >=2 S@R incidents'
    WHEN s.score = 10 THEN 'Elevated due to >=3 S@R incidents OR 1 medium and 1 S@R incident'
    ELSE 'Baseline'
  END AS defcon_reason
FROM dates d
LEFT JOIN SeverityTrend s ON d.event_date = s.event_date
LEFT JOIN totalIncTrend t ON d.event_date = t.event_date
LEFT JOIN TPTrend p ON d.event_date = p.event_date
ORDER BY d.event_date
""",
r"""
-- =====================================================================
-- 2. DBR DEFCON
-- =====================================================================
CREATE OR REPLACE TABLE DBR_DEFCON_30 AS
WITH date_range AS (
  SELECT
    date_trunc('day', date_add(current_date(), -i)) AS day
  FROM
    (SELECT explode(sequence(0, 29))) t(i)
),
low AS (
  SELECT
    date_trunc('day', a.closed_at) AS day,
    count(a.INCIDENTID) as totalClosed,
    concat(
      lpad(floor(avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60), 2, '0'),
      ':',
      lpad(floor(avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) % 60), 2, '0')
    ) as email_sent_minus_submit_hhmm,
    coalesce(
      case
        when avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 <= 4 then 12
        when avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 > 4 and avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 < 4.5 then 15
        when avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 >= 4.5 and avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 < 5 then 21
        when avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 >= 5 and avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 < 6 then 27
        when avg(timestampdiff(
          MINUTE,
          b.INCSUBMITTEDDATETIME,
          cast(a.u_initial_email_sent_dt as timestamp)
        )) / 60 >= 6 then 30
      end, 12
    ) as score
  FROM snow_latest_record_parsed_view a
  INNER JOIN pc_scb_mdbn_work b
    ON a.INCIDENTID = b.PYID
  WHERE b.BIZRISKRATING LIKE '%Low%'
        AND a.closed_at >= current_date() - INTERVAL 30 DAYS
  GROUP BY day
),
medium AS (
  SELECT
    date_trunc('day', a.closed_at) AS day,
    count(a.INCIDENTID) as totalClosed,
    concat(
      lpad(floor(avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60), 2, '0'),
      ':',
      lpad(floor(avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) % 60), 2, '0')
    ) as email_sent_minus_submit_hhmm,
    case
      when avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) is null then 12
      when avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 <= 4 then 12
      when avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 > 4 and avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 < 4.5 then 15
      when avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 >= 4.5 and avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 < 5 then 21
      when avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 >= 5 and avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 < 6 then 27
      when avg(timestampdiff(
        MINUTE,
        b.INCSUBMITTEDDATETIME,
        cast(a.u_initial_email_sent_dt as timestamp)
      )) / 60 >= 6 then 30
    end as score
  FROM snow_latest_record_parsed_view a
  INNER JOIN pc_scb_mdbn_work b
    ON a.INCIDENTID = b.PYID
  WHERE b.BIZRISKRATING LIKE '%Medium%'
        AND a.closed_at >= current_date() - INTERVAL 30 DAYS
  GROUP BY day
)
SELECT
  dr.day,
  (coalesce(l.score, 12) + coalesce(m.score, 12)) / 6 AS DBR_DEFCON,
  CASE
    WHEN coalesce(l.score, 12) = 15 THEN
      'DEFCON elevated due to Mean time to respond with Low Rating (in hours) > 4 hours'
     WHEN coalesce(l.score, 12) = 21 THEN
      'DEFCON elevated due to Mean time to respond with Low Rating (in hours) > 4.5 hours'
      WHEN coalesce(l.score, 12) = 27 THEN
      'DEFCON elevated due to Mean time to respond with Low Rating (in hours) > 5 hours'
      WHEN coalesce(l.score, 12) = 30 THEN
      'DEFCON elevated due to Mean time to respond with Low Rating (in hours) >= 6 hours'
      WHEN coalesce(m.score, 12) = 15 THEN
      'DEFCON elevated due to Mean time to respond with Medium Rating (in hours) > 4 hours'
     WHEN coalesce(m.score, 12) = 21 THEN
      'DEFCON elevated due to Mean time to respond with Medium Rating (in hours) > 4.5 hours'
      WHEN coalesce(m.score, 12) = 27 THEN
      'DEFCON elevated due to Mean time to respond with Medium Rating (in hours) > 5 hours'
      WHEN coalesce(m.score, 12) = 30 THEN
      'DEFCON elevated due to Mean time to respond with Medium Rating (in hours) >= 6 hours'
    ELSE
      'Baseline'
  END AS defcon_reason
FROM date_range dr
LEFT JOIN low l ON dr.day = l.day
LEFT JOIN medium m ON dr.day = m.day
ORDER BY dr.day
""",
r"""
-- =====================================================================
-- 3. INSIDER DEFCON  (dates by created_on = agreed Insider reporting date)
-- =====================================================================
CREATE OR REPLACE TABLE Insider_DEFCON_30 AS
WITH date_range AS (
  SELECT sequence(
    date_trunc('day', current_timestamp() - interval 30 days),
    date_trunc('day', current_timestamp()),
    interval 1 day
  ) AS dates
),
all_dates AS (
  SELECT explode(dates) AS trend_date FROM date_range
),
GRAM AS (
  SELECT 
    date(created_on) AS trend_date,
    coalesce(count_if(contains(original_value:u_insider_assessment_of_gram,'High')),0) AS count_high,
    coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) AS count_medium,
    coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Low')),0) AS count_low,
    CASE
      WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram,'High')),0) > 0 THEN 45
      WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) = 1 THEN 15
      WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) > 1 THEN 21
      ELSE 4
    END AS score,
    CASE
      WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram,'High')),0) > 0 THEN 45
      WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) = 1 THEN 15
      WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) > 1 THEN 21
      ELSE 4
    END AS gram_score_for_weightage,
    CASE
      WHEN 
        CASE
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram,'High')),0) > 0 THEN 45
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) = 1 THEN 15
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) > 1 THEN 21
          ELSE 4
        END = 4 THEN 1
      WHEN 
        CASE
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram,'High')),0) > 0 THEN 45
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) = 1 THEN 15
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) > 1 THEN 21
          ELSE 4
        END IN (15, 21) THEN 3
      WHEN 
        CASE
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram,'High')),0) > 0 THEN 45
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) = 1 THEN 15
          WHEN coalesce(count_if(contains(original_value:u_insider_assessment_of_gram, 'Medium')),0) > 1 THEN 21
          ELSE 4
        END = 45 THEN 5
      ELSE 1
    END AS weightage
  FROM rpt_intr_incidents
  WHERE short_description IS NOT NULL
    AND NOT EXISTS (                                 -- v5: noise filters live in ref_exclusions
          SELECT 1 FROM ref_exclusions x
          WHERE x.active AND x.domain_group = 'Insider' AND x.rule_type = 'description_pattern'
            AND short_description LIKE x.pattern)
    AND state NOT IN ('Cancelled', 'Draft')
    AND created_on >= current_timestamp() - interval 30 days
  GROUP BY date(created_on)
),
remediation AS (
  SELECT 
    date(created_on) AS trend_date,
    coalesce(count_if(contains(original_value:u_remediation_plan_controls_in_place,'No')),0) AS count_no,
    CASE
      WHEN coalesce(count_if(contains(original_value:u_remediation_plan_controls_in_place,'No')),0) = 1 THEN 15
      WHEN coalesce(count_if(contains(original_value:u_remediation_plan_controls_in_place,'No')),0) = 2 THEN 21
      WHEN coalesce(count_if(contains(original_value:u_remediation_plan_controls_in_place,'No')),0) = 3 THEN 27
      WHEN coalesce(count_if(contains(original_value:u_remediation_plan_controls_in_place,'No')),0) > 3 THEN 30
      ELSE 12
    END AS score
  FROM rpt_intr_incidents s
  WHERE short_description IS NOT NULL
    AND NOT EXISTS (                                 -- v5: noise filters live in ref_exclusions
          SELECT 1 FROM ref_exclusions x
          WHERE x.active AND x.domain_group = 'Insider' AND x.rule_type = 'description_pattern'
            AND short_description LIKE x.pattern)
    AND state NOT IN ('Cancelled', 'Draft')
    AND created_on >= current_timestamp() - interval 30 days
  GROUP BY date(created_on)
)
SELECT
  d.trend_date,
  (coalesce(g.score, 4) + coalesce(r.score, 12)) / (3 + coalesce(g.weightage, 1)) AS Insider_DEFCON,
  CASE
    WHEN coalesce(g.score, 4) > 4 AND coalesce(r.score, 12) > 12 THEN 'Elevated due to both high GRAM and remediation issues'
    WHEN coalesce(g.score, 4) > 4 THEN 'Elevated due to high GRAM score'
    WHEN coalesce(r.score, 12) > 12 THEN 'Elevated due to remediation issues'
    ELSE 'Baseline'
  END AS defcon_reason
FROM all_dates d
LEFT JOIN GRAM g ON d.trend_date = g.trend_date
LEFT JOIN remediation r ON d.trend_date = r.trend_date
ORDER BY d.trend_date
""",
r"""
-- =====================================================================
-- 4. CTPS DEFCON
-- NOTE: severity ladder unchanged, pending CTPS team review
--       (High incidents can be skipped in some combinations)
-- =====================================================================
CREATE OR REPLACE TABLE CTPS_DEFCON_30 AS
WITH date_range AS (
  SELECT sequence(
    DATE(CURRENT_DATE() - INTERVAL 29 DAYS),
    DATE(CURRENT_DATE()),
    INTERVAL 1 DAY
  ) AS dates
),
all_dates AS (
  SELECT explode(dates) AS event_date FROM date_range
),
severity AS (
  SELECT DATE(event_generation_time) AS event_date,
        COUNT(*) AS countofcase,
        CASE WHEN COUNT(*) = 0 THEN 0 ELSE SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) END AS cnt_medium,
        CASE WHEN COUNT(*) = 0 THEN 0 ELSE SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) END AS cnt_high,
        CASE
            WHEN COUNT(*) = 0 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 1 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 2 THEN 15
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 3 AND 4) THEN 28
            WHEN ((SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 5 AND 6) AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 1) 
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2 THEN 45
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) > 6 AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2)
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) > 3 THEN 50
            ELSE 8
        END AS score,
      CASE
        WHEN 
          CASE
            WHEN COUNT(*) = 0 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 1 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 2 THEN 15
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 3 AND 4) THEN 28
            WHEN ((SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 5 AND 6) AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 1) 
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2 THEN 45
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) > 6 AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2)
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) > 3 THEN 50
            ELSE 8
          END = 8 THEN 2
        WHEN 
          CASE
            WHEN COUNT(*) = 0 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 1 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 2 THEN 15
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 3 AND 4) THEN 28
            WHEN ((SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 5 AND 6) AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 1) 
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2 THEN 45
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) > 6 AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2)
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) > 3 THEN 50
            ELSE 8
          END = 15 THEN 3
        WHEN 
          CASE
            WHEN COUNT(*) = 0 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 1 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 2 THEN 15
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 3 AND 4) THEN 28
            WHEN ((SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 5 AND 6) AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 1) 
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2 THEN 45
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) > 6 AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2)
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) > 3 THEN 50
            ELSE 8
          END = 28 THEN 4
        WHEN 
          CASE
            WHEN COUNT(*) = 0 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 1 THEN 8
            WHEN SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) = 2 THEN 15
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 3 AND 4) THEN 28
            WHEN ((SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) BETWEEN 5 AND 6) AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 1) 
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2 THEN 45
            WHEN (SUM(CASE WHEN event_severity = '3 - Medium' THEN 1 ELSE 0 END) > 6 AND SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) = 2)
                 OR SUM(CASE WHEN event_severity = '2 - High' THEN 1 ELSE 0 END) > 3 THEN 50
            ELSE 8
          END IN (45, 50) THEN 5
        ELSE NULL
      END AS weightage
    FROM rpt_ctpi_incidents
    WHERE state != "Cancelled"
      AND event_generation_time >= (CURRENT_TIMESTAMP() - interval 30 days)
    GROUP BY DATE(event_generation_time)
),
volume AS (
  SELECT DATE(event_generation_time) AS event_date,
    COUNT(id) AS CTPICountOfOpen,
    CASE
      WHEN COUNT(id) <= 5 THEN 12
      WHEN COUNT(id) BETWEEN 6 AND 10 THEN 15
      WHEN COUNT(id) BETWEEN 11 AND 15 THEN 21   -- v2: was 10-15 (overlapped)
      WHEN COUNT(id) BETWEEN 16 AND 20 THEN 27   -- v2: was 15-20 (overlapped)
      WHEN COUNT(id) > 20 THEN 30
    END AS score
  FROM rpt_ctpi_incidents
  WHERE state != "Cancelled"
    AND event_generation_time >= (CURRENT_TIMESTAMP() - interval 30 days)
  GROUP BY DATE(event_generation_time)
)
SELECT
  d.event_date,
  (COALESCE(severity.score, 8) + COALESCE(volume.score, 12)) / (3 + COALESCE(severity.weightage, 2)) AS CTPS_DEFCON,
   CASE
        WHEN (COALESCE(severity.cnt_medium, 0) > 6 AND COALESCE(severity.cnt_high, 0) = 2)
                 OR COALESCE(severity.cnt_high, 0) > 3 THEN '>6 Medium TP incidents OR >3 High (ongoing)(>6 Medium TP Incidents AND 2 High (ongoing) OR >3 High Incidents)'
        WHEN ((COALESCE(severity.cnt_medium, 0) BETWEEN 5 AND 6) AND COALESCE(severity.cnt_high, 0) = 1) 
                 OR COALESCE(severity.cnt_high, 0) = 2 THEN '5 - 6 Medium TP incidents OR 2 High (ongoing) (5-6 Medium TP Incidents AND 1 High (ongoing) OR 2 High Incidents)'
        WHEN (COALESCE(severity.cnt_medium, 0) BETWEEN 3 AND 4) THEN '3 - 4 Medium TP incidents OR 1 High (ongoing) (3-4 Medium)'
        WHEN COALESCE(severity.cnt_medium, 0) = 2 THEN '2 Medium TP incidents (ongoing)'
        WHEN COALESCE(volume.CTPICountOfOpen, 0) > 20 THEN 'Critical incident volume (>20)'
        WHEN COALESCE(volume.CTPICountOfOpen, 0) BETWEEN 16 AND 20 THEN 'High incident volume (16-20)'
        WHEN COALESCE(volume.CTPICountOfOpen, 0) BETWEEN 11 AND 15 THEN 'Medium incident volume (11-15)'
        WHEN COALESCE(volume.CTPICountOfOpen, 0) BETWEEN 6 AND 10 THEN 'Elevated number of incident volume (6-10)'
        ELSE 'Baseline'
      END AS defcon_reason
FROM all_dates d
LEFT JOIN severity ON d.event_date = severity.event_date
LEFT JOIN volume ON d.event_date = volume.event_date
ORDER BY d.event_date
""",
r"""
-- =====================================================================
-- 5. DLP DEFCON  (new in v3)
-- v4: Very High grades (5C-5E) are counted with High (confirmed by Fusion).
-- =====================================================================
CREATE OR REPLACE TABLE DLP_DEFCON_30 AS
WITH date_range AS (
  SELECT sequence(
    date_trunc('day', current_timestamp() - interval 30 days),
    date_trunc('day', current_timestamp()),
    interval 1 day
  ) AS dates
),
all_dates AS (
  SELECT explode(dates) AS trend_date FROM date_range
),

Severity AS (
  SELECT
    d.trend_date,
    COALESCE(a.severity_cnt, 0) AS severity_cnt,
    CASE                                                   -- v3: high-grade conditions first
      WHEN COALESCE(a.cnt_high, 0) >= 3 THEN 50
      WHEN COALESCE(a.cnt_medium, 0) > 5
           OR (COALESCE(a.cnt_high, 0) BETWEEN 1 AND 2) THEN 45
      WHEN COALESCE(a.cnt_medium, 0) BETWEEN 4 AND 5 THEN 21
      WHEN COALESCE(a.cnt_medium, 0) BETWEEN 1 AND 3 THEN 10
      ELSE 8
    END AS score,
    CASE
      WHEN COALESCE(a.cnt_high, 0) >= 3 THEN 5
      WHEN COALESCE(a.cnt_medium, 0) > 5
           OR (COALESCE(a.cnt_high, 0) BETWEEN 1 AND 2) THEN 5
      WHEN COALESCE(a.cnt_medium, 0) BETWEEN 4 AND 5 THEN 3
      WHEN COALESCE(a.cnt_medium, 0) BETWEEN 1 AND 3 THEN 2
      ELSE 2
    END AS weightage
  FROM all_dates d
  LEFT JOIN (
    SELECT
      date(closed_at) AS trend_date,
      COUNT(*) AS severity_cnt,
      count_if(grade_or_rating rlike '(4A|4B|3B|3C|3D|3E|2E)') AS cnt_medium,   -- Medium grades (was cnt_low)
      count_if(grade_or_rating rlike '(5C|5D|5E|5A|5B|4C|4D|4E)') AS cnt_high   -- High + Very High grades (v4)
    FROM rpt_dlp_actions
    WHERE grade_or_rating IS NOT NULL
      AND closed_at >= current_timestamp() - interval 30 days
    GROUP BY date(closed_at)
  ) a
    ON d.trend_date = a.trend_date
),

Escalated AS (
  SELECT
    d.trend_date,
    COALESCE(a.escalated_cnt, 0) AS escalated_cnt,
    CASE
      WHEN COALESCE(a.escalated_cnt, 0) = 0 THEN 12
      WHEN COALESCE(a.escalated_cnt, 0) <= 10 THEN 12
      WHEN COALESCE(a.escalated_cnt, 0) <= 20 THEN 15
      WHEN COALESCE(a.escalated_cnt, 0) <= 25 THEN 21
      WHEN COALESCE(a.escalated_cnt, 0) <= 30 THEN 27
      ELSE 30
    END AS score
  FROM all_dates d
  LEFT JOIN (
    SELECT
      date(date_escalated) AS trend_date,
      COUNT(*) AS escalated_cnt
    FROM rpt_dlp_actions AS a
    JOIN rpt_dlp_incidents AS i
      ON a.event_id = i.id
    -- v5: excluded assignment groups and policies live in ref_exclusions; blanks are kept
    WHERE NOT EXISTS (SELECT 1 FROM ref_exclusions x
                      WHERE x.active AND x.domain_group = 'DLP' AND x.rule_type = 'assignment_group'
                        AND x.pattern = coalesce(get_json_object(a.original_value, '$["assignment_group.name"]'), ''))
      AND NOT EXISTS (SELECT 1 FROM ref_exclusions x
                      WHERE x.active AND x.domain_group = 'DLP' AND x.rule_type = 'policy'
                        AND x.pattern = coalesce(i.original_value:u_policy::string, ''))
      AND date_escalated >= current_timestamp() - INTERVAL 30 days
    GROUP BY date(date_escalated)
  ) a
    ON d.trend_date = a.trend_date
),

Proofpoint AS (
  SELECT
    date(value:ts::timestamp) AS trend_date,
    COUNT(DISTINCT value:guid) AS total_alert,
    CASE
      WHEN COUNT(DISTINCT value:guid) <= 15000 THEN 12
      WHEN COUNT(DISTINCT value:guid) <= 20000 THEN 15
      WHEN COUNT(DISTINCT value:guid) <= 25000 THEN 21
      WHEN COUNT(DISTINCT value:guid) <= 30000 THEN 27
      ELSE 30
    END AS score
  FROM proofpoint_dlp_raw            -- production: data_cyber_prod_ea.proofpoint.proofpoint_dlp
  WHERE ingestion_date >= current_date() - interval 30 days
    AND value:msg.header.subject::string NOT LIKE 'Undeliverable:%'
    AND (value:filter.modules.regulation.rules[0].severity IS NOT NULL
         OR value:filter.modules.regulation.rules[1].severity IS NOT NULL)
    AND value:ts::timestamp >= current_timestamp() - interval 30 days
  GROUP BY date(value:ts::timestamp)
)

SELECT
  d.trend_date,
  ((coalesce(s.score, 8) + coalesce(e.score, 12) + coalesce(p.score, 12))     -- v3: baseline defaults
    / (6 + coalesce(s.weightage, 2))) AS DLP_DEFCON,
  CASE
    WHEN coalesce(s.score, 8) = 50 THEN 'Elevated due to >= 3 DLP incidents with a High or Very High grade (5A-5E, 4C-4E)'
    WHEN coalesce(s.score, 8) = 45 THEN 'Elevated due to > 5 DLP incidents with a Medium grade, or 1-2 with a High or Very High grade'
    WHEN coalesce(s.score, 8) = 21 THEN 'Elevated due to 4-5 DLP incidents with a Medium grade (4A-4B, 3B-3E, 2E)'
    WHEN coalesce(s.score, 8) = 10 THEN 'Elevated due to 1-3 DLP incidents with a Medium grade (4A-4B, 3B-3E, 2E)'
    WHEN coalesce(e.score, 12) = 30 THEN 'Elevated due to > 30 DLP cases being escalated'
    WHEN coalesce(e.score, 12) = 27 THEN 'Elevated due to 26 - 30 DLP cases being escalated'
    WHEN coalesce(e.score, 12) = 21 THEN 'Elevated due to 21 - 25 DLP cases being escalated'
    WHEN coalesce(e.score, 12) = 15 THEN 'Elevated due to 11 - 20 DLP cases being escalated'
    WHEN coalesce(p.score, 12) = 30 THEN 'Elevated due to > 30000 Proofpoint alerts'
    WHEN coalesce(p.score, 12) = 27 THEN 'Elevated due to 25001 - 30000 Proofpoint alerts'
    WHEN coalesce(p.score, 12) = 21 THEN 'Elevated due to 20001 - 25000 Proofpoint alerts'
    WHEN coalesce(p.score, 12) = 15 THEN 'Elevated due to 15001 - 20000 Proofpoint alerts'
    ELSE 'Baseline'
  END AS defcon_reason
FROM all_dates d
LEFT JOIN Severity   s ON d.trend_date = s.trend_date
LEFT JOIN Escalated  e ON d.trend_date = e.trend_date
LEFT JOIN Proofpoint p ON d.trend_date = p.trend_date
ORDER BY d.trend_date
""",
r"""
-- =====================================================================
-- 6. FUSION DEFCON  (v5: weights, domain on/off and overrides read from ref_weights)
-- =====================================================================
CREATE OR REPLACE TABLE FUSION_DEFCON_30 AS
WITH domain_scores AS (
  SELECT CAST(trend_date AS DATE) AS dt, 'DLP' AS domain, MAX(DLP_DEFCON) AS defcon_score
  FROM DLP_DEFCON_30 GROUP BY CAST(trend_date AS DATE)
  UNION ALL
  SELECT CAST(event_date AS DATE) AS dt, 'CDC' AS domain, MAX(defcon_score) AS defcon_score
  FROM CDC_DEFCON_30 GROUP BY CAST(event_date AS DATE)
  UNION ALL
  SELECT CAST(event_date AS DATE) AS dt, 'CTPS' AS domain, MAX(CTPS_DEFCON) AS defcon_score
  FROM CTPS_DEFCON_30 GROUP BY CAST(event_date AS DATE)
  UNION ALL
  SELECT CAST(day AS DATE) AS dt, 'DBR' AS domain, MAX(DBR_DEFCON) AS defcon_score
  FROM DBR_DEFCON_30 GROUP BY CAST(day AS DATE)
  UNION ALL
  SELECT CAST(trend_date AS DATE) AS dt, 'INSIDER' AS domain, MAX(Insider_DEFCON) AS defcon_score
  FROM Insider_DEFCON_30 GROUP BY CAST(trend_date AS DATE)
),

daily_scores AS (
  SELECT
    dt,
    MAX(CASE WHEN domain = 'DLP' THEN defcon_score END) AS DLP_DEFCON,
    MAX(CASE WHEN domain = 'CDC' THEN defcon_score END) AS CDC_DEFCON,
    MAX(CASE WHEN domain = 'DBR' THEN defcon_score END) AS DBR_DEFCON,
    MAX(CASE WHEN domain = 'INSIDER' THEN defcon_score END) AS INSIDER_DEFCON,
    MAX(CASE WHEN domain = 'CTPS' THEN defcon_score END) AS CTPS_DEFCON
  FROM domain_scores
  GROUP BY dt
),

-- v5: one row of settings from ref_weights. A domain switched off (active = false) gets weight 0
-- and is left out of the escalation counts; its own DEFCON is still calculated and shown.
w AS (
  SELECT
    MAX(CASE WHEN item = 'weight_DLP'     THEN CAST(active AS INT) END) AS on_dlp,
    MAX(CASE WHEN item = 'weight_CDC'     THEN CAST(active AS INT) END) AS on_cdc,
    MAX(CASE WHEN item = 'weight_DBR'     THEN CAST(active AS INT) END) AS on_dbr,
    MAX(CASE WHEN item = 'weight_INSIDER' THEN CAST(active AS INT) END) AS on_insider,
    MAX(CASE WHEN item = 'weight_CTPS'    THEN CAST(active AS INT) END) AS on_ctps,
    MAX(CASE WHEN item = 'weight_DLP'     AND active THEN value ELSE 0 END) AS w_dlp,
    MAX(CASE WHEN item = 'weight_CDC'     AND active THEN value ELSE 0 END) AS w_cdc,
    MAX(CASE WHEN item = 'weight_DBR'     AND active THEN value ELSE 0 END) AS w_dbr,
    MAX(CASE WHEN item = 'weight_INSIDER' AND active THEN value ELSE 0 END) AS w_insider,
    MAX(CASE WHEN item = 'weight_CTPS'    AND active THEN value ELSE 0 END) AS w_ctps,
    MAX(CASE WHEN item = 'floor'                   THEN value END) AS floor_value,
    MAX(CASE WHEN item = 'override_critical_value' THEN value END) AS ov_critical,
    MAX(CASE WHEN item = 'override_four_value'     THEN value END) AS ov_four,
    MAX(CASE WHEN item = 'override_four_count'     THEN value END) AS ov_four_count,
    MAX(CASE WHEN item = 'override_three_value'    THEN value END) AS ov_three,
    MAX(CASE WHEN item = 'override_three_count'    THEN value END) AS ov_three_count
  FROM ref_weights
),

fusion_calculation AS (
  SELECT
    d.dt, d.DLP_DEFCON, d.CDC_DEFCON, d.DBR_DEFCON, d.INSIDER_DEFCON, d.CTPS_DEFCON,
    w.ov_critical, w.ov_four, w.ov_four_count, w.ov_three, w.ov_three_count,

    GREATEST(
      w.floor_value,
      COALESCE(d.DLP_DEFCON, 0)     * w.w_dlp +
      COALESCE(d.CDC_DEFCON, 0)     * w.w_cdc +
      COALESCE(d.DBR_DEFCON, 0)     * w.w_dbr +
      COALESCE(d.INSIDER_DEFCON, 0) * w.w_insider +
      COALESCE(d.CTPS_DEFCON, 0)    * w.w_ctps
    ) AS raw_fusion_defcon,

    CASE WHEN w.on_dlp = 1     AND d.DLP_DEFCON > 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_cdc = 1     AND d.CDC_DEFCON > 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_dbr = 1     AND d.DBR_DEFCON > 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_insider = 1 AND d.INSIDER_DEFCON > 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_ctps = 1    AND d.CTPS_DEFCON > 7 THEN 1 ELSE 0 END
      AS high_count,

    CASE WHEN w.on_dlp = 1     AND d.DLP_DEFCON > 4 AND d.DLP_DEFCON <= 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_cdc = 1     AND d.CDC_DEFCON > 4 AND d.CDC_DEFCON <= 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_dbr = 1     AND d.DBR_DEFCON > 4 AND d.DBR_DEFCON <= 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_insider = 1 AND d.INSIDER_DEFCON > 4 AND d.INSIDER_DEFCON <= 7 THEN 1 ELSE 0 END +
    CASE WHEN w.on_ctps = 1    AND d.CTPS_DEFCON > 4 AND d.CTPS_DEFCON <= 7 THEN 1 ELSE 0 END
      AS elevated_count,

    CASE
      WHEN (w.on_dlp = 1 AND d.DLP_DEFCON > 9) OR (w.on_cdc = 1 AND d.CDC_DEFCON > 9)
        OR (w.on_dbr = 1 AND d.DBR_DEFCON > 9) OR (w.on_insider = 1 AND d.INSIDER_DEFCON > 9)
        OR (w.on_ctps = 1 AND d.CTPS_DEFCON > 9)
      THEN 1 ELSE 0
    END AS any_critical
  FROM daily_scores d CROSS JOIN w
)

SELECT
  dt, DLP_DEFCON, CDC_DEFCON, DBR_DEFCON, INSIDER_DEFCON, CTPS_DEFCON,
  ROUND(raw_fusion_defcon, 2) AS raw_fusion_defcon,
  high_count,
  elevated_count,
  any_critical,
  ROUND(
    CASE
      WHEN any_critical = 1                  THEN GREATEST(raw_fusion_defcon, ov_critical)
      WHEN high_count >= 2                   THEN GREATEST(raw_fusion_defcon, ov_critical)
      WHEN elevated_count >= ov_four_count   THEN GREATEST(raw_fusion_defcon, ov_four)
      WHEN elevated_count = ov_three_count   THEN GREATEST(raw_fusion_defcon, ov_three)
      ELSE raw_fusion_defcon
    END,
    2
  ) AS fusion_defcon_numeric
FROM fusion_calculation
ORDER BY dt
"""
]

def run_defcon():
    for stmt in DEFCON_SQL:
        spark.sql(stmt)
    print('DEFCON v5 recomputed')

# COMMAND ----------

# Gold tables (created on first run)
spark.sql("""
CREATE TABLE IF NOT EXISTS gold_defcon_live (
  computed_at TIMESTAMP, dt DATE, domain STRING, score DOUBLE, band STRING, band_rank INT, reason STRING
) COMMENT 'Today-so-far DEFCON per domain and FUSION, appended every live run. Latest row per domain = current posture.'
""")
spark.sql("""
CREATE TABLE IF NOT EXISTS gold_defcon_daily (
  dt DATE, domain STRING, score DOUBLE, band STRING, band_rank INT, reason STRING,
  computed_at TIMESTAMP, is_final BOOLEAN
) COMMENT 'Daily DEFCON per domain and FUSION. Days before today are final after the 06:00 close.'
""")
spark.sql("""
CREATE TABLE IF NOT EXISTS gold_alert_event (
  alert_id STRING, rule_id STRING, rule_name STRING, level STRING, domain_group STRING,
  entity_key STRING, title STRING, detail STRING, first_seen_at TIMESTAMP, notified BOOLEAN
) COMMENT 'One row per alert. Fires once per rule + entity; SQL Alerts notify on new rows.'
""")
spark.sql("""
CREATE TABLE IF NOT EXISTS gold_daily_facts (
  report_date DATE, pack_id STRING, as_of TIMESTAMP, facts STRING
) COMMENT 'Frozen fact pack (JSON) per report day. The AI report may only use these facts.'
""")
spark.sql("""
CREATE TABLE IF NOT EXISTS gold_ai_commentary (
  report_date DATE, pack_id STRING, prompt_name STRING, prompt_version STRING, model STRING,
  draft STRING, groundedness_pass BOOLEAN, judge_scores STRING, decision STRING,
  sent_at TIMESTAMP, created_at TIMESTAMP
) COMMENT 'AI report drafts, check results and delivery outcome (filled by the report step)'
""")
spark.sql("""
CREATE TABLE IF NOT EXISTS gold_alert_shadow (
  alert_id STRING, rule_id STRING, rule_name STRING, level STRING, domain_group STRING,
  entity_key STRING, title STRING, detail STRING, first_seen_at TIMESTAMP, notified BOOLEAN
) COMMENT 'Alerts from rules in test (shadow) mode: same shape as gold_alert_event, never notified.'
""")
spark.sql("""
CREATE TABLE IF NOT EXISTS rule_run_log (
  run_at TIMESTAMP, rule_id STRING, mode STRING, outcome STRING, new_alerts BIGINT, error STRING
) COMMENT 'One row per alert rule per run: ok / error. A failed rule is skipped; the pipeline carries on.'
""")
# Rule tables are owned by the rules control panel (notebook 01)
for t, needed in [("ref_alert_rules", "condition_sql"), ("ref_weights", "active"), ("ref_exclusions", "rule_id"), ("ref_report_rules", "item")]:
    if not spark.catalog.tableExists(f"{CATALOG}.{SCHEMA}.{t}") or needed not in [f.name for f in spark.table(t).schema]:
        raise Exception(f"Rule table {t} missing or out of date - run 01_reference_tables (rules control panel) first")

# COMMAND ----------

BAND = """CASE WHEN {s} IS NULL THEN NULL WHEN {s} <= 4 THEN 'Baseline' WHEN {s} <= 7 THEN 'Elevated'
                 WHEN {s} <= 9 THEN 'High' ELSE 'Critical' END"""
RANK = """CASE WHEN {s} IS NULL THEN NULL WHEN {s} <= 4 THEN 0 WHEN {s} <= 7 THEN 1 WHEN {s} <= 9 THEN 2 ELSE 3 END"""

# All DEFCON outputs in one long shape: dt, domain, score, reason
DEFCON_LONG = f"""
  SELECT CAST(event_date AS DATE) AS dt, 'CDC' AS domain, CAST(defcon_score AS DOUBLE) AS score, defcon_reason AS reason FROM CDC_DEFCON_30
  UNION ALL SELECT CAST(day AS DATE), 'DBR', CAST(DBR_DEFCON AS DOUBLE), defcon_reason FROM DBR_DEFCON_30
  UNION ALL SELECT CAST(trend_date AS DATE), 'INSIDER', CAST(Insider_DEFCON AS DOUBLE), defcon_reason FROM Insider_DEFCON_30
  UNION ALL SELECT CAST(event_date AS DATE), 'CTPS', CAST(CTPS_DEFCON AS DOUBLE), defcon_reason FROM CTPS_DEFCON_30
  UNION ALL SELECT CAST(trend_date AS DATE), 'DLP', CAST(DLP_DEFCON AS DOUBLE), defcon_reason FROM DLP_DEFCON_30
  UNION ALL SELECT CAST(dt AS DATE), 'FUSION', CAST(fusion_defcon_numeric AS DOUBLE),
    CASE WHEN any_critical = 1 OR high_count >= 2 THEN 'Escalation override: a domain is critical or 2+ domains are high'
         WHEN elevated_count >= 4 THEN 'Escalation override: 4 or more domains elevated'
         WHEN elevated_count = 3 THEN 'Escalation override: 3 domains elevated'
         WHEN fusion_defcon_numeric > 4 THEN 'Weighted blend of domain scores'
         ELSE 'Baseline' END
  FROM FUSION_DEFCON_30
"""

def defcon_select(where):
    return f"""
    SELECT dt, domain, score, {BAND.format(s='score')} AS band, {RANK.format(s='score')} AS band_rank, reason
    FROM ({DEFCON_LONG}) WHERE {where}
    QUALIFY row_number() OVER (PARTITION BY dt, domain ORDER BY score DESC) = 1"""

def write_live():
    spark.sql(f"""
    INSERT INTO gold_defcon_live
    SELECT current_timestamp(), dt, domain, score, band, band_rank, reason
    FROM ({defcon_select("dt = current_date()")})
    """)

# Proofpoint regulation-rule alerts per hour: the volume that feeds DLP DEFCON (same filters, distinct GUIDs).
# Production source: data_cyber_prod_ea.proofpoint.proofpoint_dlp (named proofpoint_dlp_raw in this schema).
PP_RAW_TABLE = "proofpoint_dlp_raw"

def write_pp_regulation():
    spark.sql(f"""
    CREATE OR REPLACE TABLE gold_proofpoint_regulation_hourly
    COMMENT 'Proofpoint regulation-rule alerts per GMT hour (excl. Undeliverable), last 30 days - the volume used in DLP DEFCON. Not the SC-DLP quarantine count.'
    AS
    SELECT date_trunc('HOUR', value:ts::timestamp) AS alert_hour,
           COUNT(DISTINCT value:guid) AS regulation_alerts
    FROM {PP_RAW_TABLE}
    WHERE ingestion_date >= current_date() - INTERVAL 30 DAYS
      AND value:msg.header.subject::string NOT LIKE 'Undeliverable:%'
      AND (value:filter.modules.regulation.rules[0].severity IS NOT NULL
           OR value:filter.modules.regulation.rules[1].severity IS NOT NULL)
      AND value:ts::timestamp >= current_timestamp() - INTERVAL 30 DAYS
    GROUP BY 1
    """)

def write_daily():
    spark.sql(f"""
    MERGE INTO gold_defcon_daily t
    USING (SELECT *, current_timestamp() AS computed_at, dt < current_date() AS is_final
           FROM ({defcon_select("dt IS NOT NULL")})) s
    ON t.dt = s.dt AND t.domain = s.domain
    WHEN MATCHED THEN UPDATE SET t.score = s.score, t.band = s.band, t.band_rank = s.band_rank,
         t.reason = s.reason, t.computed_at = s.computed_at, t.is_final = s.is_final
    WHEN NOT MATCHED THEN INSERT *
    """)

# COMMAND ----------

# Alert rule engine. Each rule's condition is a SQL query stored in ref_alert_rules (column condition_sql).
# Rules with status 'on' write to gold_alert_event (notified); 'test' writes to gold_alert_shadow (never notified);
# 'off' is skipped. Every rule runs on its own: a failing rule is logged in rule_run_log and the others carry on.
CURRENT_BANDS = """
  SELECT domain, band FROM gold_defcon_live WHERE dt = current_date()
  QUALIFY row_number() OVER (PARTITION BY domain ORDER BY computed_at DESC) = 1
"""

def evaluate_alerts():
    rules = spark.sql("""SELECT rule_id, status, threshold, condition_sql FROM ref_alert_rules
                         WHERE status IN ('on', 'test') AND condition_sql IS NOT NULL""").collect()
    log = []
    for r in rules:
        target = "gold_alert_event" if r.status == "on" else "gold_alert_shadow"
        cond = r.condition_sql.replace("{threshold}", str(r.threshold if r.threshold is not None else 0))
        try:
            before = spark.table(target).count()
            spark.sql(f"""
            INSERT INTO {target}
            SELECT uuid(), rr.rule_id, rr.rule_name,
                   -- level = DEFCON band (today so far) of the related domain or of FUSION
                   CASE WHEN rr.level_follows = 'OPERATIONAL' THEN 'Operational' ELSE coalesce(cur.band, 'Baseline') END,
                   c.domain_group, c.entity_key, c.title, c.detail, current_timestamp(), false
            FROM ({cond}) c
            JOIN ref_alert_rules rr ON rr.rule_id = '{r.rule_id}'
            LEFT JOIN ({CURRENT_BANDS}) cur
              ON cur.domain = CASE rr.level_follows WHEN 'DOMAIN' THEN upper(c.domain_group) ELSE rr.level_follows END
            WHERE NOT EXISTS (SELECT 1 FROM {target} a WHERE a.rule_id = '{r.rule_id}' AND a.entity_key = c.entity_key)
            """)
            log.append((r.rule_id, r.status, "ok", spark.table(target).count() - before, None))
        except Exception as e:
            log.append((r.rule_id, r.status, "error", 0, str(e).split("\n")[0][:500]))
    if log:
        spark.createDataFrame(log, "rule_id string, mode string, outcome string, new_alerts bigint, error string") \
             .selectExpr("current_timestamp() AS run_at", "*").write.mode("append").saveAsTable("rule_run_log")
    for rid, mode, outcome, n, err in log:
        print(f"  {rid:5s} {mode:4s} {outcome:5s} new={n}" + (f"  ERROR: {err[:120]}" if err else ""))
    failed = [x[0] for x in log if x[2] == "error"]
    print(f"alert rules run: {len(log)}, failed: {failed or 'none'}")

# COMMAND ----------

# Fact pack for the 9 AM report: everything the AI may say, as numbers with fact IDs. No free text, no names.
FACTS = """
WITH p AS (SELECT date_sub(current_date(), 1) AS d),
inc AS (SELECT *, date(coalesce(logged_date, incident_date)) AS opened_on, date(closed_at) AS closed_on FROM silver_unified_incident),
fus AS (
  SELECT max(CASE WHEN dt = p.d THEN score END) AS score,
         max(CASE WHEN dt = p.d THEN band END) AS band,
         max(CASE WHEN dt = p.d THEN reason END) AS reason,
         max(CASE WHEN dt = date_sub(p.d, 1) THEN score END) AS prev_score,
         round(avg(CASE WHEN dt BETWEEN date_sub(p.d, 7) AND date_sub(p.d, 1) THEN score END), 2) AS avg_7d
  FROM gold_defcon_daily, p WHERE domain = 'FUSION'
),
dom AS (
  SELECT sort_array(collect_list(named_struct(
           'fact_id', concat('D-', t.domain), 'domain', t.domain, 'score', round(t.score, 2), 'band', t.band,
           'prev_score', round(y.score, 2), 'reason', t.reason))) AS domains
  FROM gold_defcon_daily t
  CROSS JOIN p
  LEFT JOIN gold_defcon_daily y ON y.domain = t.domain AND y.dt = date_sub(p.d, 1)
  WHERE t.dt = p.d AND t.domain <> 'FUSION'
),
tr AS (
  SELECT sort_array(collect_list(named_struct(
           'fact_id', concat('T-', domain_group), 'domain', domain_group, 'opened', opened, 'closed', closed,
           'open_now', open_now, 'avg_7d', avg_7d, 'avg_30d', avg_30d,
           'spike', opened >= __SPIKE_MIN__ AND opened >= __SPIKE_FACTOR__ * avg_7d,
           'peak_hour_count', peak_hour, 'hourly_avg_7d', hourly_avg_7d,
           'hourly_spike', coalesce(peak_hour, 0) >= __HOURLY_MIN__ AND peak_hour >= __HOURLY_FACTOR__ * hourly_avg_7d,
           'opened_by_severity', named_struct('critical', sev_c, 'high', sev_h, 'medium', sev_m, 'low', sev_l, 'sar', sev_s)))) AS trends
  FROM (
    SELECT domain_group,
           count_if(opened_on = p.d) AS opened,
           count_if(closed_on = p.d) AS closed,
           count_if(lifecycle = 'Open') AS open_now,
           round(count_if(opened_on BETWEEN date_sub(p.d, 7) AND date_sub(p.d, 1)) / 7, 1) AS avg_7d,
           round(count_if(opened_on BETWEEN date_sub(p.d, 30) AND date_sub(p.d, 1)) / 30, 1) AS avg_30d,
           count_if(opened_on = p.d AND severity_norm = 'Critical') AS sev_c,
           count_if(opened_on = p.d AND severity_norm = 'High') AS sev_h,
           count_if(opened_on = p.d AND severity_norm = 'Medium') AS sev_m,
           count_if(opened_on = p.d AND severity_norm = 'Low') AS sev_l,
           count_if(opened_on = p.d AND severity_norm = 'S@R') AS sev_s,
           round(count_if(opened_on BETWEEN date_sub(p.d, 7) AND date_sub(p.d, 1)) / (7 * 24), 2) AS hourly_avg_7d
    FROM inc, p GROUP BY domain_group
  ) t
  LEFT JOIN (
    SELECT domain_group AS hr_domain, max(n) AS peak_hour
    FROM (SELECT domain_group, date_trunc('hour', coalesce(logged_date, incident_date)) AS h, count(*) AS n
          FROM inc, p WHERE opened_on = p.d GROUP BY ALL)
    GROUP BY domain_group
  ) hr ON hr.hr_domain = t.domain_group
),
nt AS (
  SELECT collect_list(named_struct('fact_id', concat('N-', CAST(rn AS STRING)), 'incident_key', incident_key, 'domain', domain_group,
           'severity', severity_norm, 'country', country, 'type', incident_type, 'lifecycle', lifecycle,
           'age_hours', age_h, 'ciso', escalated_to_CISO)) AS notable
  FROM (
    SELECT *, CAST(round((unix_timestamp(current_timestamp()) - unix_timestamp(coalesce(logged_date, incident_date))) / 3600) AS INT) AS age_h,
           row_number() OVER (ORDER BY coalesce(severity_rank, 9), coalesce(logged_date, incident_date) DESC) AS rn
    FROM inc, p
    WHERE severity_norm IN ('Critical', 'High', 'Medium', 'S@R') AND (opened_on = p.d OR closed_on = p.d)
  ) WHERE severity_norm IN ('Critical', 'High') OR rn <= __NOTABLE_MIN__      -- every Critical/High, at least top N (ref_report_rules)
),
wl AS (
  SELECT collect_list(named_struct('fact_id', concat('W-', CAST(rn AS STRING)), 'incident_key', incident_key, 'domain', domain_group,
           'severity', severity_norm, 'days_open', days_open)) AS watch_list
  FROM (
    SELECT *, datediff(current_date(), opened_on) AS days_open,
           row_number() OVER (ORDER BY coalesce(severity_rank, 9), opened_on) AS rn
    FROM inc WHERE lifecycle = 'Open' AND severity_norm IN ('Critical', 'High')   -- ongoing = not closed (agreed)
  ) WHERE rn <= __WATCH_MAX__
),
xd AS (
  SELECT collect_list(named_struct('fact_id', concat('X-', country), 'country', country, 'domains', domains, 'incidents', n)) AS cross_domain
  FROM (
    SELECT country, array_sort(collect_set(domain_group)) AS domains, count(*) AS n
    FROM inc, p WHERE opened_on = p.d AND severity_norm IN ('Critical', 'High', 'Medium') AND country IS NOT NULL AND country <> ''
    GROUP BY country HAVING count(DISTINCT domain_group) >= 2
  )
),
ex AS (
  SELECT named_struct('fact_id', 'E-1',
           'impacted_hunts', (SELECT count(*) FROM silver_easm_hunts WHERE impact = 'Impacted'),
           'impacted_cves', (SELECT slice(array_sort(collect_set(CVE)), 1, 10) FROM silver_easm_hunts WHERE impact = 'Impacted'),
           'open_critical_findings', (SELECT count(*) FROM silver_easm_findings WHERE status = 'open' AND cvssv3_score >= 9)) AS exposure
),
em AS (
  SELECT named_struct('fact_id', 'M-1',
           'high', count_if(date(Incident_Date_Time) = p.d AND severity = 'High'),
           'medium', count_if(date(Incident_Date_Time) = p.d AND severity = 'Medium'),
           'low', count_if(date(Incident_Date_Time) = p.d AND severity = 'Low'),
           'high_avg_7d', round(count_if(date(Incident_Date_Time) BETWEEN date_sub(p.d, 7) AND date_sub(p.d, 1) AND severity = 'High') / 7, 1),
           'regulation_alerts', (SELECT sum(regulation_alerts) FROM gold_proofpoint_regulation_hourly WHERE date(alert_hour) = date_sub(current_date(), 1)),
           'regulation_alerts_avg_7d', (SELECT round(sum(regulation_alerts) / 7, 0) FROM gold_proofpoint_regulation_hourly
                                        WHERE date(alert_hour) BETWEEN date_sub(current_date(), 8) AND date_sub(current_date(), 2))) AS email_dlp
  FROM silver_proofpoint_alert, p
),
td AS (
  SELECT sort_array(collect_list(named_struct('fact_id', concat('L-', domain), 'domain', domain, 'score', round(score, 2),
           'band', band, 'reason', reason, 'computed_at', computed_at))) AS today_so_far
  FROM (SELECT * FROM gold_defcon_live WHERE dt = current_date()
        QUALIFY row_number() OVER (PARTITION BY domain ORDER BY computed_at DESC) = 1)
),
al AS (
  SELECT collect_list(named_struct('fact_id', concat('A-', rule_id), 'rule', rule_name, 'level', level, 'count', n)) AS alerts
  FROM (SELECT rule_id, rule_name, level, count(*) AS n FROM gold_alert_event, p
        WHERE first_seen_at >= CAST(p.d AS TIMESTAMP) GROUP BY ALL)
)
SELECT p.d AS report_date, concat(CAST(p.d AS STRING), '_v1') AS pack_id, current_timestamp() AS as_of,
  to_json(named_struct(
    'header', named_struct('report_date', p.d, 'as_of', current_timestamp(), 'timezone', 'GMT',
                           'silver_refreshed_at', (SELECT max(refreshed_at) FROM silver_unified_incident),
                           'proofpoint_refreshed_at', (SELECT max(refreshed_at) FROM silver_proofpoint_alert)),
    'defcon', named_struct('fusion', named_struct('fact_id', 'D-FUSION', 'score', round(fus.score, 2), 'band', fus.band,
                                                  'prev_score', round(fus.prev_score, 2), 'avg_7d', fus.avg_7d, 'reason', fus.reason),
                           'domains', dom.domains),
    'today_so_far', td.today_so_far,
    'trends', tr.trends, 'notable', nt.notable, 'watch_list', wl.watch_list, 'cross_domain', xd.cross_domain,
    'exposure', ex.exposure, 'email_dlp', em.email_dlp, 'alerts', al.alerts
  )) AS facts
FROM p, fus, dom, tr, nt, wl, xd, ex, em, td, al
"""

def build_facts():
    rr = {r.item: r.value for r in spark.table("ref_report_rules").collect()}
    q = (FACTS.replace("__SPIKE_MIN__", str(rr.get("spike_min", 3.0)))
              .replace("__SPIKE_FACTOR__", str(rr.get("spike_factor", 2.0)))
              .replace("__HOURLY_MIN__", str(rr.get("hourly_spike_min", 10.0)))
              .replace("__HOURLY_FACTOR__", str(rr.get("hourly_spike_factor", 2.0)))
              .replace("__NOTABLE_MIN__", str(int(rr.get("notable_min", 3))))
              .replace("__WATCH_MAX__", str(int(rr.get("watch_list_max", 20)))))
    spark.sql(f"""
    MERGE INTO gold_daily_facts t USING ({q}) s ON t.report_date = s.report_date
    WHEN MATCHED THEN UPDATE SET *
    WHEN NOT MATCHED THEN INSERT *
    """)
    print("fact pack written for", spark.sql("SELECT max(report_date) FROM gold_daily_facts").collect()[0][0])

# COMMAND ----------

if MODE == "live":
    run_defcon(); write_live(); write_pp_regulation(); evaluate_alerts()
elif MODE == "close":
    run_defcon(); write_daily(); write_live(); write_pp_regulation(); evaluate_alerts()
elif MODE == "facts":
    run_defcon(); write_live(); write_pp_regulation()   # today-so-far DEFCON for the 9 AM headline
    if spark.table("gold_defcon_daily").count() == 0:
        write_daily()                        # first run: make sure daily DEFCON exists
    build_facts()

# COMMAND ----------

# MAGIC %md
# MAGIC ## Check the results

# COMMAND ----------

display(spark.sql("""
  SELECT domain, dt, round(score, 2) AS score, band, reason, computed_at
  FROM gold_defcon_live QUALIFY row_number() OVER (PARTITION BY domain ORDER BY computed_at DESC) = 1
  ORDER BY CASE domain WHEN 'FUSION' THEN 0 ELSE 1 END, domain
"""))

# COMMAND ----------

display(spark.sql("""
  SELECT rule_id, rule_name, level, count(*) AS alerts, max(first_seen_at) AS latest
  FROM gold_alert_event GROUP BY ALL ORDER BY rule_id
"""))

# COMMAND ----------

if spark.table("gold_daily_facts").count():
    d, f = spark.sql("SELECT report_date, facts FROM gold_daily_facts ORDER BY report_date DESC LIMIT 1").collect()[0]
    print(f"Fact pack for {d}:")
    print(json.dumps(json.loads(f), indent=2)[:6000])
else:
    print(f"No fact pack yet - this run used mode = '{MODE}'. Set the mode widget to 'facts' and run again.")

# COMMAND ----------

# MAGIC %md
# MAGIC ## First run and schedule
# MAGIC 1. Run `close` once (fills `gold_defcon_daily` for the last 30 days and the first live row), then `facts`.
# MAGIC 2. Add to the Lakeflow Job, each **after** its Silver task:
# MAGIC    * `live` — every 15 min (after Silver `refresh`)
# MAGIC    * `close` — 06:00 GMT (after Silver `daily`)
# MAGIC    * `facts` — 08:30 GMT (report sent 09:00 GMT)
# MAGIC 3. Create **Databricks SQL Alerts** on `gold_alert_event` (new rows since the last check) with the Teams / email destinations from `ref_alert_rules.notify`.
# MAGIC
# MAGIC The first alert run will flag everything currently true (impacted hunts, critical open findings, today's band). After that, each rule + entity fires only once.
