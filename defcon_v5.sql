-- Table names are unqualified; the USE statements below set the catalog and schema.

USE CATALOG situational_awareness;
USE SCHEMA situational_awareness_schema;
SET TIME ZONE 'GMT';   -- DEFCON days are GMT days (agreed with Fusion)

-- =====================================================================
-- Fusion ROC - DEFCON calculations                         v5 - 3 Dec 2026
--
-- Changes in v5 (rules framework) - same results with the default rule tables:
--   1. Insider noise filters read from ref_exclusions
--   2. DLP excluded assignment groups and policies read from ref_exclusions
--   3. Fusion weights, domain on/off, floor and override values read from ref_weights
--      (a domain switched off gets weight 0 and is left out of the escalation counts)
--
--
-- Changes in v4 (agreed with Fusion team, 2 Dec):
--   1. Insider noise filters: typo fixed ('%Data Exfiltration - Rule%'),
--      '%Fusion%' (capital F) added
--   2. DLP: Very High grades (5C-5E) now counted with High
--   3. DLP: Proofpoint alerts counted as COUNT(DISTINCT value:guid)
--   4. Days are GMT (SET TIME ZONE 'GMT')
--
--
-- Statements 1-4 (CDC, DBR, Insider, CTPS) are unchanged from v2.
--
-- New in v3 (updated calculation, with the agreed fixes):
--   5. DLP DEFCON added as a fifth domain
--      a. Severity: high-grade conditions checked first, so high-grade
--         cases are never skipped (was: medium-grade counts checked first)
--      b. Proofpoint default for a day with no data: 12 (baseline), was 4
--      c. Exclusions: only the Korea assignment group and the four listed
--         policies are excluded; blank values are kept (coalesce added);
--         the "priority <> ''" filter is removed
--      d. Reason text aligned with the bands and the DLP grade scale
--   6. Fusion DEFCON with five domains, weights DLP/CDC/DBR/Insider 0.14,
--      CTPS 0.44 (signed off by the Fusion team)
--      a. DLP elevated check uses DLP_DEFCON (was CDC_DEFCON - typo)
--      b. Override: elevated_count >= 4 -> 6.1 ; elevated_count = 3 -> 5.1
--
-- DLP grade scale (grade_or_rating):
--   Very High 5C-5E | High 5A-5B, 4C-4E | Medium 4A-4B, 3B-3E, 2E | Low 3A, 2A-2D, 1A-1E
--   The severity score counts Medium and High grades, as in the original query.
--   v4: Very High (5C-5E) counted with High, as confirmed by the Fusion team.
--
-- Proofpoint: DLP DEFCON reads the full-history raw table.
--   Production: data_cyber_prod_ea.proofpoint.proofpoint_dlp
--   This schema: proofpoint_dlp_raw (same columns; renamed because the
--   30-day parsed table is also called proofpoint_dlp)
-- Not changed (pending): CTPS severity ladder - awaiting CTPS team.
-- =====================================================================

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
;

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
;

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
;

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
;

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
;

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
;
