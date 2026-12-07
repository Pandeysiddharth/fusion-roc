-- Databricks notebook source
-- MAGIC %md
-- MAGIC # Fusion ROC · Outlook: forecast bands (phase 1)
-- MAGIC
-- MAGIC Uses Databricks **`ai_forecast()`** to say what is *normal* for the next 7 days, per domain:
-- MAGIC
-- MAGIC | Table | One row per | Purpose |
-- MAGIC |---|---|---|
-- MAGIC | `gold_forecast_input` | series × day | Daily history fed to the forecast: incidents logged per domain, and final DEFCON per domain and FUSION |
-- MAGIC | `gold_forecast_latest` | series × future day | Today's forecast with an expected range (lower / upper) for today and the next 7 days |
-- MAGIC | `gold_forecast_history` | run × series × day | Every forecast ever made, to check accuracy over time |
-- MAGIC | `gold_forecast_check` | series × completed day | Was the actual value **above**, **below** or **within** the range forecast that morning? |
-- MAGIC | `gold_outlook` | domain | DEFCON outlook for the next 7 days: highest expected band, worst-case band, first day it is expected to reach Elevated / High |
-- MAGIC
-- MAGIC **Requirements**
-- MAGIC * Attach this notebook to a **Pro or Serverless SQL warehouse** (`ai_forecast` runs only on SQL warehouses), not to a cluster.
-- MAGIC * Version `2` of `ai_forecast` is recommended. If it errors with "not enabled", ask an admin to enable *AI Forecast V2 / Predictive AI Functions* under **Previews**, or change `version => '2'` to `'1'` in the `ai_forecast` call.
-- MAGIC
-- MAGIC **Settings:** catalog, schema and days of history are SQL variables in the next cells (defaults `situational_awareness`, `situational_awareness_schema`, 90). Horizon (7 days), range (90%) and `ai_forecast` version (2) are written in the `ai_forecast` call, because that function only accepts typed values. Nothing to fill in.
-- MAGIC
-- MAGIC **Schedule:** daily at 06:20 GMT, after 05_correlation. Days are GMT. A forecast is an expectation, not a fact.

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## Settings
-- MAGIC Change the catalog, schema or history length below if needed, then **Run all**. The forecast settings (horizon, range, version) are written directly in the `ai_forecast` call in section 2.

-- COMMAND ----------

DECLARE OR REPLACE VARIABLE v_catalog STRING DEFAULT 'situational_awareness';

-- COMMAND ----------

DECLARE OR REPLACE VARIABLE v_schema STRING DEFAULT 'situational_awareness_schema';

-- COMMAND ----------

DECLARE OR REPLACE VARIABLE v_lookback_days INT DEFAULT 90;          -- days of history used

-- COMMAND ----------

USE CATALOG IDENTIFIER(v_catalog);

-- COMMAND ----------

USE SCHEMA IDENTIFIER(v_schema);

-- COMMAND ----------

SET TIME ZONE 'GMT';

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 1 · History fed to the forecast
-- MAGIC Completed days only (up to yesterday). Days with no incidents count as 0. DEFCON uses the final daily score.

-- COMMAND ----------

CREATE OR REPLACE TABLE gold_forecast_input
COMMENT 'Daily history used by ai_forecast: series = metric|domain (incidents per domain; final DEFCON per domain and FUSION). Completed GMT days only.'
AS
WITH days AS (
  SELECT explode(sequence(date_sub(current_date(), v_lookback_days), date_sub(current_date(), 1))) AS ds
),
doms AS (SELECT explode(array('CDC', 'DBR', 'INSIDER', 'CTPS', 'DLP')) AS domain),
inc AS (
  SELECT upper(domain_group) AS domain, date(coalesce(logged_date, incident_date)) AS ds, count(*) AS n
  FROM silver_unified_incident
  WHERE lifecycle <> 'Cancelled'
  GROUP BY ALL
)
SELECT concat('incidents|', d.domain) AS series, days.ds, CAST(coalesce(inc.n, 0) AS DOUBLE) AS value
FROM days CROSS JOIN doms d
LEFT JOIN inc ON inc.domain = d.domain AND inc.ds = days.ds
UNION ALL
SELECT concat('defcon|', domain), dt, score
FROM gold_defcon_daily
WHERE dt BETWEEN date_sub(current_date(), v_lookback_days) AND date_sub(current_date(), 1);

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 2 · Forecast with ai_forecast
-- MAGIC One call forecasts every series (incidents and DEFCON for each domain) for today and the next 7 days.

-- COMMAND ----------

CREATE OR REPLACE TABLE gold_forecast_latest
COMMENT 'Latest ai_forecast output: expected value and range per series for today and the next days. Lower bound clipped at 0 (incidents) / 4 (DEFCON).'
AS
SELECT
  current_date()                                   AS run_date,
  split_part(series, '|', 1)                       AS metric,
  split_part(series, '|', 2)                       AS domain,
  ds                                               AS forecast_date,
  round(greatest(value_forecast, CASE WHEN series LIKE 'defcon|%' THEN 4.0 ELSE 0.0 END), 2) AS forecast,
  round(greatest(value_lower,    CASE WHEN series LIKE 'defcon|%' THEN 4.0 ELSE 0.0 END), 2) AS lower,
  round(greatest(value_upper,    CASE WHEN series LIKE 'defcon|%' THEN 4.0 ELSE 0.0 END), 2) AS upper,
  current_timestamp()                              AS computed_at
FROM ai_forecast(
  TABLE(SELECT series, ds, value FROM gold_forecast_input),
  -- ai_forecast needs typed values here (not variables). To change a setting, edit it on this line:
  horizon                   => date_add(current_date(), 8),   -- today + the next 7 days (end date is exclusive)
  time_col                  => 'ds',
  value_col                 => 'value',
  group_col                 => 'series',
  prediction_interval_width => 0.9,                           -- 90% expected range
  frequency                 => 'D',
  version                   => '2'                            -- use '1' if version 2 is not enabled
);

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 3 · Keep every forecast, then check yesterday
-- MAGIC A forecast made on a morning covers that same day. Once the day is complete, its actual value is compared with that morning's range.

-- COMMAND ----------

CREATE TABLE IF NOT EXISTS gold_forecast_history
COMMENT 'Every forecast run (append-only), used to check accuracy'
AS SELECT * FROM gold_forecast_latest WHERE 1 = 0;

-- COMMAND ----------

DELETE FROM gold_forecast_history WHERE run_date = current_date();

-- COMMAND ----------

INSERT INTO gold_forecast_history SELECT * FROM gold_forecast_latest;

-- COMMAND ----------

CREATE OR REPLACE TABLE gold_forecast_check
COMMENT 'For each completed day: actual vs the range forecast that morning. status = Above range / Below range / Within range.'
AS
WITH actuals AS (
  SELECT split_part(series, '|', 1) AS metric, split_part(series, '|', 2) AS domain, ds, value AS actual
  FROM gold_forecast_input
)
SELECT h.metric, h.domain, h.forecast_date AS check_date, h.forecast, h.lower, h.upper, a.actual,
       CASE WHEN a.actual > h.upper THEN 'Above range'
            WHEN a.actual < h.lower THEN 'Below range'
            ELSE 'Within range' END AS status,
       round(a.actual - h.forecast, 2) AS difference,
       current_timestamp() AS computed_at
FROM gold_forecast_history h
JOIN actuals a ON a.metric = h.metric AND a.domain = h.domain AND a.ds = h.forecast_date
WHERE h.run_date = h.forecast_date;

-- COMMAND ----------

-- MAGIC %md
-- MAGIC ## 4 · DEFCON outlook per domain

-- COMMAND ----------

CREATE OR REPLACE TABLE gold_outlook
COMMENT 'DEFCON outlook for the next days per domain and FUSION: highest expected band, worst-case band (upper bound), first day expected to reach Elevated / High.'
AS
SELECT
  domain,
  run_date,
  max(forecast) AS max_forecast,
  max(upper)    AS max_upper,
  CASE WHEN max(forecast) <= 4 THEN 'Baseline' WHEN max(forecast) <= 7 THEN 'Elevated'
       WHEN max(forecast) <= 9 THEN 'High' ELSE 'Critical' END AS outlook_band,
  CASE WHEN max(upper) <= 4 THEN 'Baseline' WHEN max(upper) <= 7 THEN 'Elevated'
       WHEN max(upper) <= 9 THEN 'High' ELSE 'Critical' END AS worst_case_band,
  min(CASE WHEN forecast > 4 THEN forecast_date END) AS first_elevated_date,
  min(CASE WHEN forecast > 7 THEN forecast_date END) AS first_high_date,
  max(forecast_date) AS horizon_end,
  current_timestamp() AS computed_at
FROM gold_forecast_latest
WHERE metric = 'defcon'
GROUP BY domain, run_date;

-- COMMAND ----------

SELECT domain, outlook_band, worst_case_band, max_forecast, max_upper, first_elevated_date, first_high_date
FROM gold_outlook
ORDER BY CASE domain WHEN 'FUSION' THEN 0 ELSE 1 END, domain;

-- COMMAND ----------

SELECT metric, domain, forecast_date, forecast, lower, upper
FROM gold_forecast_latest
WHERE metric = 'incidents'
ORDER BY domain, forecast_date;

-- COMMAND ----------

SELECT metric, domain, check_date, actual, forecast, lower, upper, status
FROM gold_forecast_check
WHERE check_date >= date_sub(current_date(), 7)
ORDER BY check_date DESC, metric, domain;
