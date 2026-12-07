-- Table names are unqualified; the USE statements below set the catalog and schema.

USE CATALOG situational_awareness;
USE SCHEMA situational_awareness_schema;

-- Proofpoint (source query) ----------------------------------------------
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
  WHERE ingestion_date >= date_sub(current_date(), 2)
    AND CAST(Incident_date_time AS TIMESTAMP) >= date_add(HOUR, -24, current_timestamp())
    AND Quarantine_Folder = 'SC-DLP'
)
SELECT DISTINCT Incident_ID, severity, Incident_Date_Time
FROM ProofPoint;

-- watchTowr hunts (source query) ------------------------------------------
SELECT *,
  coalesce(
    nullif(regexp_extract(title, '(CVE[^)\s]*)', 1), ''),
    regexp_extract(title, '\\(([^)]+)\\)', 1)
  ) AS CVE,
  CASE WHEN total_findings > 0 OR total_assets > 0 THEN 'Impacted' ELSE 'No Impact' END AS impact
FROM watchtowr_hunts
QUALIFY row_number() OVER (PARTITION BY id ORDER BY ingestion_date DESC) = 1;

-- watchTowr findings (source query) ---------------------------------------
SELECT *
FROM (
  SELECT *, element_at(tags, 1).id AS tag_id, element_at(tags, 1).name AS tag_name,
    row_number() OVER (PARTITION BY id ORDER BY ingestion_timestamp DESC) AS rn
  FROM watchtowr_findings
)
WHERE rn = 1;
