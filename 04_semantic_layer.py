# Databricks notebook source
# MAGIC %md
# MAGIC # Fusion ROC · Semantic layer
# MAGIC
# MAGIC Defines every business metric **once**, in Unity Catalog, so the dashboard, the 9 AM report and the Genie Agent all give the same numbers.
# MAGIC
# MAGIC 1. **Descriptions and keys** on the Silver and Gold tables (Genie reads them).
# MAGIC 2. **Fifteen metric views** (nine core + six correlation and outlook views, created once 05 and 06 have run) (YAML spec 1.1) with display names, synonyms, comments and formats:
# MAGIC
# MAGIC | Metric view | Built on | Answers questions like |
# MAGIC |---|---|---|
# MAGIC | `mv_incidents` | silver_unified_incident | "How many High incidents in CTPS this week?" |
# MAGIC | `mv_defcon_daily` | gold_defcon_daily | "What was the Fusion DEFCON yesterday, and why?" |
# MAGIC | `mv_defcon_live` | gold_defcon_live | "What is the DEFCON right now?" |
# MAGIC | `mv_dbr_response` | DBR source tables | "Is breach response time slipping?" |
# MAGIC | `mv_alerts` | gold_alert_event | "What alerts fired overnight?" |
# MAGIC | `mv_exposure_findings` | silver_easm_findings | "How many critical open findings by business unit?" |
# MAGIC | `mv_exposure_hunts` | silver_easm_hunts | "Which CVEs impact us right now?" |
# MAGIC | `mv_email_dlp` | silver_proofpoint_alert | "How many emails were quarantined (SC-DLP)?" |
# MAGIC | `mv_proofpoint_regulation` | gold_proofpoint_regulation_hourly | "How many Proofpoint regulation alerts today?" (DLP DEFCON input) |
# MAGIC | `mv_incident_links` | gold_incident_links | "Which incidents are linked to this breach?" |
# MAGIC | `mv_incident_clusters` | gold_incident_clusters | "Show cross-domain stories that are still open" |
# MAGIC | `mv_signal_correlation` | gold_signal_correlation | "Which signals tend to move before DBR incidents?" |
# MAGIC | `mv_forecast` | gold_forecast_latest | "How many CDC incidents are expected tomorrow?" |
# MAGIC | `mv_outlook` | gold_outlook | "Which domain is likely to reach High this week?" |
# MAGIC | `mv_forecast_check` | gold_forecast_check | "Which domains were busier than expected yesterday?" |
# MAGIC
# MAGIC Re-run whenever a definition changes. Requires Databricks Runtime 17.2+ or a SQL warehouse (metric view spec 1.1). Days are GMT.

# COMMAND ----------

dbutils.widgets.text("catalog", "situational_awareness", "Catalog")
dbutils.widgets.text("schema", "situational_awareness_schema", "Schema")
CATALOG = dbutils.widgets.get("catalog")
SCHEMA  = dbutils.widgets.get("schema")
T = f"{CATALOG}.{SCHEMA}"
spark.sql(f"USE CATALOG `{CATALOG}`")
spark.sql(f"USE SCHEMA `{SCHEMA}`")
spark.sql("SET TIME ZONE 'GMT'")
print(f"Semantic layer for {T}")

# COMMAND ----------

# 1. Table descriptions (what one row is, and what it is for)
TABLE_COMMENTS = {
  "silver_unified_incident": "One row per security incident (CDC, DBR, Insider, CTPS, DLP) with its latest state. Key incident_key = domain_group|incident_id. Built from the unified incident script (v5) with history. Days are GMT.",
  "silver_incident_daily_snapshot": "One row per incident per GMT day: the incident's state at the end of that day. Used for trends and 7/30-day averages.",
  "silver_proofpoint_alert": "One row per Proofpoint SC-DLP quarantine alert (Proofpoint query), kept beyond 24 hours.",
  "silver_easm_hunts": "Latest snapshot of each watchTowr CVE hunt, with the CVE and an Impacted / No Impact flag.",
  "silver_easm_findings": "Latest snapshot of each watchTowr vulnerability finding on internet-facing assets.",
  "gold_defcon_daily": "One DEFCON score per domain (CDC, DBR, INSIDER, CTPS, DLP) and FUSION per GMT day. Bands: 4 Baseline, >4-7 Elevated, >7-9 High, >9 Critical.",
  "gold_defcon_live": "Today-so-far DEFCON per domain and FUSION, appended every refresh. The newest row per domain is the current posture.",
  "gold_alert_event": "One row per alert raised by rules R1-R9 (see ref_alert_rules). Each rule + item fires once.",
  "gold_daily_facts": "Frozen JSON fact pack per report day: the only input the AI-written 9 AM report may use.",
  "gold_ai_commentary": "AI report drafts, check results and delivery record.",
  "gold_incident_links": "Pairs of linked incidents: one quotes the other (strong), same third party (medium), same country across domains (weak).",
  "gold_incident_clusters": "One row per cluster (story) of linked incidents: size, domains, story in time order, worst severity, open incidents.",
  "gold_signal_correlation": "Latest correlation between daily signals, signal_a leading signal_b by 0-7 days. Patterns, not causes.",
  "gold_forecast_latest": "Latest ai_forecast per series (incidents per domain, DEFCON per domain and FUSION) for today and the next 7 days, with range.",
  "gold_forecast_check": "Actual vs that morning's forecast range for completed days: Above / Below / Within range.",
  "gold_outlook": "DEFCON outlook per domain for the next 7 days from ai_forecast: expected and worst-case band, first Elevated / High date.",
  "gold_proofpoint_regulation_hourly": "Proofpoint regulation-rule alerts per GMT hour (distinct GUIDs, excluding Undeliverable), last 30 days. The volume used in DLP DEFCON; not the SC-DLP quarantine count.",
}
for t, txt in TABLE_COMMENTS.items():
    if spark.catalog.tableExists(f"{T}.{t}"):
        spark.sql(f"COMMENT ON TABLE {t} IS '" + txt.replace("'", "\\'") + "'")

COLUMN_COMMENTS = {
  "silver_unified_incident": {
    "incident_key": "Unique key: domain_group|incident_id",
    "domain_group": "CDC, DBR, Insider, CTPS or DLP",
    "lifecycle": "Open, Closed or Cancelled. Ongoing = Open.",
    "severity_norm": "Common severity: Critical, High, Medium, S@R (Service@Risk), Low",
    "severity_rank": "1 Critical, 2 High, 3 Medium, 4 S@R, 5 Low",
    "logged_date": "When the record was created in the source (GMT). Default reporting date.",
    "incident_date": "When the underlying event happened (GMT)",
    "closed_at": "When the incident was closed (GMT)",
    "is_reconciled": "True when closed by the daily clean-up, not by a closed slice of the unified script",
    "short_description": "Free text - may contain names; never shown in the leadership email",
  },
  "gold_defcon_daily": {
    "dt": "GMT day", "domain": "CDC, DBR, INSIDER, CTPS, DLP or FUSION", "score": "DEFCON score, 4 (baseline) to 10",
    "band": "Baseline, Elevated, High or Critical", "reason": "Plain-English reason for the score", "is_final": "True for completed days",
  },
}
for t, cols in COLUMN_COMMENTS.items():
    for col, txt in cols.items():
        spark.sql(f"ALTER TABLE {t} ALTER COLUMN {col} COMMENT '" + txt.replace("'", "\\'") + "'")

# Keys (informational; help Genie join correctly)
def try_sql(q):
    try:
        spark.sql(q)
    except Exception as e:
        print("skipped:", q.split("ADD")[0].strip()[:60], "-", str(e).split("\n")[0][:100])
for col in ["dt", "domain"]:
    try_sql(f"ALTER TABLE gold_defcon_daily ALTER COLUMN {col} SET NOT NULL")
try_sql("ALTER TABLE gold_defcon_daily ADD CONSTRAINT pk_gold_defcon_daily PRIMARY KEY (dt, domain)")
print("descriptions and keys applied")

# COMMAND ----------

# 2. Metric view definitions (YAML spec 1.1). {T} is replaced with catalog.schema.
METRIC_VIEWS = {
"mv_incidents": r"""
version: '1.1'
comment: Security incidents across CDC, DBR, Insider, CTPS and DLP - one row per incident, latest state. Days are GMT.
source: '{T}.silver_unified_incident'
dimensions:
- name: incident_id
  expr: incident_id
  display_name: Incident ID
  comment: Source system incident number (e.g. SIR..., DBR..., INT...). Use to list individual incidents.
  synonyms:
  - incident number
  - case id
  - ticket
  - reference
- name: domain
  expr: domain_group
  display_name: Domain
  comment: 'Security domain: CDC (Cyber Defence Centre), DBR (Data Breach), Insider (Insider Threat), CTPS (Client & Third-Party Security), DLP (Data Leakage Prevention)'
  synonyms:
  - area
  - team
  - function
  - security domain
- name: lifecycle
  expr: lifecycle
  display_name: Lifecycle
  comment: Open, Closed or Cancelled. Ongoing = Open (not closed).
  synonyms:
  - open or closed
  - ongoing
  - state group
- name: status
  expr: status
  display_name: Status
  comment: Status as recorded in the source system
  synonyms:
  - state
  - workflow status
- name: severity
  expr: severity_norm
  display_name: Severity
  comment: 'Common severity scale. Order from most to least severe: Critical, High, Medium, S@R (Service@Risk), Low'
  synonyms:
  - priority
  - criticality
  - risk level
  - seriousness
- name: severity_rank
  expr: severity_rank
  display_name: Severity Rank
  comment: 1 Critical, 2 High, 3 Medium, 4 S@R, 5 Low - use to sort by severity
- name: country
  expr: country
  display_name: Country
  comment: Country of the incident (ISO code)
  synonyms:
  - location
  - market
  - region
- name: incident_type
  expr: incident_type
  display_name: Incident Type
  comment: Category of the incident as recorded by the domain
  synonyms:
  - category
  - type
  - kind
- name: third_party
  expr: impacted_third_party
  display_name: Third Party
  comment: Impacted third party (CTPS incidents)
  synonyms:
  - vendor
  - supplier
  - partner
- name: logged_date
  expr: DATE(coalesce(logged_date, incident_date))
  display_name: Logged Date
  comment: GMT date the incident was logged. Default date for 'incidents on a day'.
  synonyms:
  - date
  - reported date
  - created date
  - day
  format:
    type: date
    date_format: year_month_day
- name: logged_hour
  expr: DATE_TRUNC('HOUR', coalesce(logged_date, incident_date))
  display_name: Logged Hour
  comment: GMT hour the incident was logged
  synonyms:
  - hour
- name: event_date
  expr: DATE(incident_date)
  display_name: Event Date
  comment: GMT date the underlying event happened (can be earlier than the logged date)
  synonyms:
  - occurred date
  - event day
  format:
    type: date
    date_format: year_month_day
- name: closed_date
  expr: DATE(closed_at)
  display_name: Closed Date
  comment: GMT date the incident was closed
  synonyms:
  - resolved date
  - closure date
  format:
    type: date
    date_format: year_month_day
- name: escalated_to_ciso
  expr: escalated_to_CISO
  display_name: Escalated to CISO
  comment: yes / no (CDC)
  synonyms:
  - ciso escalation
- name: reconciled
  expr: is_reconciled
  display_name: Closed by Clean-up
  comment: True when the incident was closed by the daily reconciliation rather than by a closed slice of the unified script
measures:
- name: incidents
  expr: COUNT(1)
  display_name: Incidents
  comment: Number of incidents
  synonyms:
  - incident count
  - number of incidents
  - cases
  - volume
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: open_incidents
  expr: COUNT(1) FILTER (WHERE lifecycle = 'Open')
  display_name: Open Incidents
  comment: Incidents not yet closed (ongoing)
  synonyms:
  - ongoing incidents
  - active incidents
  - open cases
  - backlog
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: closed_incidents
  expr: COUNT(1) FILTER (WHERE lifecycle = 'Closed')
  display_name: Closed Incidents
  comment: Incidents closed
  synonyms:
  - resolved incidents
  - closures
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: high_plus_incidents
  expr: COUNT(1) FILTER (WHERE severity_norm IN ('Critical', 'High'))
  display_name: Critical and High Incidents
  comment: Incidents with Critical or High severity
  synonyms:
  - major incidents
  - serious incidents
  - high severity incidents
  - notable incidents
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: critical_incidents
  expr: COUNT(1) FILTER (WHERE severity_norm = 'Critical')
  display_name: Critical Incidents
  comment: Incidents with Critical severity
  synonyms:
  - critical cases
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: sar_incidents
  expr: COUNT(1) FILTER (WHERE severity_norm = 'S@R')
  display_name: Service@Risk Incidents
  comment: CDC incidents tagged S@R (Service@Risk); ranks between Medium and Low
  synonyms:
  - S@R
  - service at risk
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: ciso_escalations
  expr: COUNT(1) FILTER (WHERE escalated_to_CISO = 'yes')
  display_name: CISO Escalations
  comment: Incidents escalated to the CISO
  synonyms:
  - escalated to CISO
  - CISO cases
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: true_positives
  expr: COUNT(1) FILTER (WHERE analysis_outcome = 'True Positive')
  display_name: True Positives
  comment: Incidents analysed as true positive (mainly CDC and CTPS)
  synonyms:
  - TP
  - confirmed incidents
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: mean_hours_to_close
  expr: AVG((UNIX_TIMESTAMP(closed_at) - UNIX_TIMESTAMP(coalesce(logged_date, incident_date))) / 3600) FILTER (WHERE lifecycle = 'Closed' AND closed_at IS NOT NULL)
  display_name: Mean Hours to Close
  comment: Average hours from logged to closed, closed incidents only
  synonyms:
  - time to close
  - MTTR
  - resolution time
  format:
    type: number
    decimal_places:
      type: max
      places: 1
""",
"mv_defcon_daily": r"""
version: '1.1'
comment: 'Daily DEFCON per domain and overall (FUSION). Days before today are final after the 06:00 GMT close. Bands: 4 Baseline, >4-7 Elevated, >7-9 High, >9 Critical.'
source: '{T}.gold_defcon_daily'
dimensions:
- name: defcon_date
  expr: dt
  display_name: DEFCON Date
  comment: GMT day the score applies to
  synonyms:
  - date
  - day
  format:
    type: date
    date_format: year_month_day
- name: domain
  expr: domain
  display_name: Domain
  comment: CDC, DBR, INSIDER, CTPS, DLP, or FUSION for the overall score
  synonyms:
  - area
  - overall
  - fusion
- name: band
  expr: band
  display_name: DEFCON Band
  comment: Baseline, Elevated, High or Critical
  synonyms:
  - level
  - threat level
  - status
- name: reason
  expr: reason
  display_name: Reason
  comment: Plain-English reason the score is at this level
  synonyms:
  - why
  - explanation
  - driver
- name: is_final
  expr: is_final
  display_name: Is Final
  comment: True for completed days
measures:
- name: defcon_score
  expr: MAX(score)
  display_name: DEFCON Score
  comment: DEFCON score (4 = baseline, up to 10). Across several days this is the worst day.
  synonyms:
  - threat level
  - posture
  - alert level
  - defcon
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: avg_defcon_score
  expr: AVG(score)
  display_name: Average DEFCON
  comment: Average daily DEFCON score
  synonyms:
  - mean defcon
  - typical defcon
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: days_elevated_or_worse
  expr: COUNT(1) FILTER (WHERE band_rank >= 1)
  display_name: Days Elevated or Worse
  comment: Number of domain-days above baseline
  synonyms:
  - elevated days
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
""",
"mv_defcon_live": r"""
version: '1.1'
comment: Today-so-far DEFCON (GMT), recomputed every refresh. Use Current DEFCON for the latest value; it rises through the day.
source: '{T}.gold_defcon_live'
dimensions:
- name: defcon_date
  expr: dt
  display_name: DEFCON Date
  comment: GMT day
  synonyms:
  - date
  - today
  format:
    type: date
    date_format: year_month_day
- name: domain
  expr: domain
  display_name: Domain
  comment: CDC, DBR, INSIDER, CTPS, DLP, or FUSION for the overall score
  synonyms:
  - area
  - overall
  - fusion
- name: computed_hour
  expr: DATE_TRUNC('HOUR', computed_at)
  display_name: Computed Hour
  comment: GMT hour of the refresh
  synonyms:
  - hour
measures:
- name: current_defcon
  expr: MAX_BY(score, computed_at)
  display_name: Current DEFCON
  comment: Latest today-so-far DEFCON score
  synonyms:
  - current threat level
  - live defcon
  - today's defcon
  - defcon now
  - posture
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: current_band
  expr: MAX_BY(band, computed_at)
  display_name: Current Band
  comment: Latest DEFCON band
  synonyms:
  - current level
  - status now
- name: current_reason
  expr: MAX_BY(reason, computed_at)
  display_name: Current Reason
  comment: Reason behind the latest score
  synonyms:
  - why
  - driver
- name: last_refreshed
  expr: MAX(computed_at)
  display_name: Last Refreshed
  comment: Time of the latest DEFCON computation (GMT)
  synonyms:
  - as of
  - updated at
""",
"mv_dbr_response": r"""
version: '1.1'
comment: 'Data Breach (DBR) response times for closed cases: hours from case submission to the first email - the input to DBR DEFCON.'
source: SELECT v.INCIDENTID AS incident_id, w.BIZRISKRATING AS risk_rating, CAST(v.closed_at AS DATE) AS closed_date, (UNIX_TIMESTAMP(CAST(v.u_initial_email_sent_dt AS TIMESTAMP)) - UNIX_TIMESTAMP(w.INCSUBMITTEDDATETIME)) / 3600 AS hours_to_first_email FROM {T}.snow_latest_record_parsed_view v JOIN {T}.pc_scb_mdbn_work w ON v.INCIDENTID = w.PYID WHERE v.closed_at IS NOT NULL
dimensions:
- name: risk_rating
  expr: risk_rating
  display_name: Risk Rating
  comment: Business risk rating of the breach case (Low, Medium, High)
  synonyms:
  - rating
  - risk
  - severity
- name: closed_date
  expr: closed_date
  display_name: Closed Date
  comment: GMT date the case was closed
  synonyms:
  - date
  - day
  format:
    type: date
    date_format: year_month_day
measures:
- name: mean_hours_to_first_email
  expr: AVG(hours_to_first_email)
  display_name: Mean Hours to First Email
  comment: Average hours from submission to first email
  synonyms:
  - response time
  - time to respond
  - first response time
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: cases_closed
  expr: COUNT(1)
  display_name: Cases Closed
  comment: Closed breach cases
  synonyms:
  - closed cases
  - breach cases
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
""",
"mv_alerts": r"""
version: '1.1'
comment: Alerts raised by the Fusion alert rules (R1-R9). Each rule + item fires once.
source: '{T}.gold_alert_event'
dimensions:
- name: rule
  expr: rule_name
  display_name: Alert Rule
  comment: Name of the rule that fired
  synonyms:
  - rule name
  - alert type
- name: rule_id
  expr: rule_id
  display_name: Rule ID
  comment: R1-R9
- name: level
  expr: level
  display_name: Alert Level
  comment: 'Alert level = the DEFCON band (Baseline, Elevated, High, Critical) of the related domain or of the Fusion aggregate at the time the alert fired; Operational for data issues'
  synonyms:
  - priority
  - severity
- name: domain
  expr: domain_group
  display_name: Domain
  comment: Domain the alert relates to
  synonyms:
  - area
- name: alert_date
  expr: DATE(first_seen_at)
  display_name: Alert Date
  comment: GMT date the alert fired
  synonyms:
  - date
  - day
  format:
    type: date
    date_format: year_month_day
- name: alert_hour
  expr: DATE_TRUNC('HOUR', first_seen_at)
  display_name: Alert Hour
  comment: GMT hour the alert fired
  synonyms:
  - hour
  - overnight
- name: title
  expr: title
  display_name: Alert Title
  comment: Short description of the alert
  synonyms:
  - alert
  - what fired
measures:
- name: alerts
  expr: COUNT(1)
  display_name: Alerts
  comment: Number of alerts
  synonyms:
  - alert count
  - notifications
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: items_alerted
  expr: COUNT(DISTINCT entity_key)
  display_name: Items Alerted
  comment: Distinct incidents, hunts or findings alerted
  synonyms:
  - distinct alerts
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
""",
"mv_exposure_findings": r"""
version: '1.1'
comment: watchTowr findings on internet-facing assets (latest snapshot per finding).
source: '{T}.silver_easm_findings'
dimensions:
- name: severity
  expr: severity
  display_name: Finding Severity
  comment: critical, high, medium or low
  synonyms:
  - severity
  - risk
- name: status
  expr: status
  display_name: Finding Status
  comment: open, remediated or accepted_risk
  synonyms:
  - state
- name: cve
  expr: cve_id
  display_name: CVE
  comment: CVE identifier linked to the finding
  synonyms:
  - vulnerability
  - cve id
- name: asset_criticality
  expr: criticality
  display_name: Asset Criticality
  comment: Criticality of the affected asset
  synonyms:
  - asset importance
- name: business_unit
  expr: ELEMENT_AT(affected.data.businessUnits, 1).name
  display_name: Business Unit
  comment: Business unit owning the asset
  synonyms:
  - BU
  - business
  - owner
- name: host
  expr: affected.data.name
  display_name: Host
  comment: Affected hostname
  synonyms:
  - asset
  - server
  - hostname
measures:
- name: findings
  expr: COUNT(1)
  display_name: Findings
  comment: Number of findings
  synonyms:
  - vulnerabilities
  - exposures
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: open_findings
  expr: COUNT(1) FILTER (WHERE status = 'open')
  display_name: Open Findings
  comment: Findings not yet remediated
  synonyms:
  - open vulnerabilities
  - open exposures
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: critical_open_findings
  expr: COUNT(1) FILTER (WHERE status = 'open' AND cvssv3_score >= 9)
  display_name: Critical Open Findings
  comment: Open findings with CVSS 9 or higher
  synonyms:
  - critical vulnerabilities
  - critical exposures
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: avg_cvss
  expr: AVG(cvssv3_score)
  display_name: Average CVSS
  comment: Average CVSS v3 score
  synonyms:
  - cvss
  format:
    type: number
    decimal_places:
      type: max
      places: 1
- name: avg_epss
  expr: AVG(epss_score)
  display_name: Average EPSS
  comment: Average EPSS exploit likelihood
  synonyms:
  - epss
  - exploit likelihood
  format:
    type: percentage
    decimal_places:
      type: max
      places: 1
""",
"mv_exposure_hunts": r"""
version: '1.1'
comment: watchTowr CVE hunts (latest snapshot per hunt). Impacted = the bank has exposed assets for that CVE.
source: '{T}.silver_easm_hunts'
dimensions:
- name: cve
  expr: CVE
  display_name: CVE
  comment: CVE or topic of the hunt
  synonyms:
  - vulnerability
  - cve id
- name: impact
  expr: impact
  display_name: Impact
  comment: Impacted or No Impact
  synonyms:
  - exposed
  - affected
- name: hunt_title
  expr: title
  display_name: Hunt Title
  comment: Title of the hunt
  synonyms:
  - hunt
measures:
- name: hunts
  expr: COUNT(1)
  display_name: Hunts
  comment: Number of hunts
  synonyms:
  - cve hunts
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: impacted_hunts
  expr: COUNT(1) FILTER (WHERE impact = 'Impacted')
  display_name: Impacted Hunts
  comment: Hunts where the bank has exposed assets
  synonyms:
  - exposures confirmed
  - impacted CVEs
  - CVEs that hit us
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
""",
"mv_proofpoint_regulation": r"""
version: '1.1'
comment: Proofpoint regulation-rule alerts (excluding Undeliverable bounces), counted once per alert - the volume that feeds DLP DEFCON (15,000 or fewer a day is normal). Different from mv_email_dlp, which counts SC-DLP quarantined emails.
source: '{T}.gold_proofpoint_regulation_hourly'
dimensions:
- name: alert_date
  expr: DATE(alert_hour)
  display_name: Alert Date
  comment: GMT date
  synonyms:
  - date
  - day
  format:
    type: date
    date_format: year_month_day
- name: alert_hour
  expr: alert_hour
  display_name: Alert Hour
  comment: GMT hour
  synonyms:
  - hour
measures:
- name: regulation_alerts
  expr: SUM(regulation_alerts)
  display_name: Proofpoint Regulation Alerts
  comment: Emails that matched a Proofpoint regulation rule (DLP DEFCON input)
  synonyms:
  - Proofpoint alerts
  - regulation alerts
  - Proofpoint volume
  - DLP DEFCON Proofpoint alerts
  - email alert volume
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
""",
"mv_incident_links": r"""
version: '1.1'
comment: Pairs of linked incidents (last 30 days by default). explicit_reference = one incident quotes the other's ID (strong); same_third_party (medium); same_country across domains (weak).
source: '{T}.gold_incident_links'
dimensions:
- name: link_type
  expr: link_type
  display_name: Link Type
  comment: explicit_reference, same_third_party or same_country
  synonyms:
  - how linked
  - connection type
- name: strength
  expr: strength
  display_name: Link Strength
  comment: strong, medium or weak
  synonyms:
  - confidence
- name: domain_pair
  expr: domain_pair
  display_name: Domain Pair
  comment: The two domains linked, e.g. DBR + DLP
  synonyms:
  - domains
  - cross-domain pair
- name: domain_a
  expr: domain_a
  display_name: Domain A
  comment: Domain of the first incident
- name: domain_b
  expr: domain_b
  display_name: Domain B
  comment: Domain of the second incident
- name: incident_a
  expr: key_a
  display_name: Incident A
  comment: Key of the first incident (domain|ID)
  synonyms:
  - incident
- name: incident_b
  expr: key_b
  display_name: Incident B
  comment: Key of the second incident (domain|ID)
- name: linked_date
  expr: DATE(linked_at)
  display_name: Linked Date
  comment: GMT date of the later incident in the pair
  synonyms:
  - date
  - day
  format:
    type: date
    date_format: year_month_day
- name: reason
  expr: reason
  display_name: Reason
  comment: Why the two incidents are linked
  synonyms:
  - why
measures:
- name: links
  expr: COUNT(1)
  display_name: Links
  comment: Number of incident links
  synonyms:
  - connections
  - linked pairs
  - correlations
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: cross_domain_links
  expr: COUNT(1) FILTER (WHERE domain_a <> domain_b)
  display_name: Cross-domain Links
  comment: Links between incidents in different domains
  synonyms:
  - cross-domain correlations
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: avg_gap_hours
  expr: AVG(gap_hours)
  display_name: Average Gap (hours)
  comment: Average time between the two linked incidents
  synonyms:
  - time between
  format:
    type: number
    decimal_places:
      type: max
      places: 1
""",
"mv_incident_clusters": r"""
version: '1.1'
comment: Clusters of linked incidents (stories). A cluster has 2 or more incidents connected by strong or medium links.
source: '{T}.gold_incident_clusters'
dimensions:
- name: cluster_id
  expr: cluster_id
  display_name: Cluster ID
  comment: Identifier of the cluster
  synonyms:
  - story id
  - group
- name: story
  expr: story
  display_name: Story
  comment: Domains involved in time order, e.g. DLP → Insider → DBR
  synonyms:
  - sequence
  - chain
  - pattern
- name: n_domains
  expr: n_domains
  display_name: Domains Involved
  comment: How many different domains the cluster spans
  synonyms:
  - number of domains
- name: worst_severity
  expr: worst_severity
  display_name: Worst Severity
  comment: Most severe incident in the cluster
  synonyms:
  - severity
  - highest severity
- name: first_date
  expr: DATE(first_at)
  display_name: First Date
  comment: GMT date of the first incident in the cluster
  synonyms:
  - start date
  format:
    type: date
    date_format: year_month_day
- name: last_date
  expr: DATE(last_at)
  display_name: Last Date
  comment: GMT date of the latest incident in the cluster
  synonyms:
  - latest date
  format:
    type: date
    date_format: year_month_day
measures:
- name: clusters
  expr: COUNT(1)
  display_name: Clusters
  comment: Number of clusters
  synonyms:
  - stories
  - incident groups
  - linked groups
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: cross_domain_clusters
  expr: COUNT(1) FILTER (WHERE n_domains >= 2)
  display_name: Cross-domain Clusters
  comment: Clusters spanning two or more domains
  synonyms:
  - multi-domain stories
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: open_clusters
  expr: COUNT(1) FILTER (WHERE open_incidents > 0)
  display_name: Open Clusters
  comment: Clusters with at least one incident still open
  synonyms:
  - ongoing stories
  - active clusters
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: incidents_in_clusters
  expr: SUM(incidents)
  display_name: Incidents in Clusters
  comment: Total incidents that belong to a cluster
  synonyms:
  - linked incidents
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: avg_span_hours
  expr: AVG(span_hours)
  display_name: Average Span (hours)
  comment: Average time from first to last incident in a cluster
  synonyms:
  - duration
  format:
    type: number
    decimal_places:
      type: max
      places: 1
""",
"mv_signal_correlation": r"""
version: '1.1'
comment: How strongly daily signals move together, with signal A leading signal B by 0-7 days (latest run). Based on deviations from each signal's previous 7-day average. A pattern, not proof of cause.
source: '{T}.gold_signal_correlation'
dimensions:
- name: signal_a
  expr: signal_a
  display_name: Leading Signal
  comment: The signal that moves first (e.g. incidents_DLP, defcon_CTPS, quarantined_emails)
  synonyms:
  - leading indicator
  - first signal
- name: signal_b
  expr: signal_b
  display_name: Following Signal
  comment: The signal that follows
  synonyms:
  - lagging signal
  - second signal
- name: lead_days
  expr: lead_days
  display_name: Lead (days)
  comment: How many days signal A moves before signal B (0 = same day)
  synonyms:
  - lag
  - days ahead
- name: strength
  expr: strength
  display_name: Correlation Strength
  comment: strong (|r| >= 0.6), moderate (>= 0.4) or weak
  synonyms:
  - strength
- name: same_domain
  expr: same_domain
  display_name: Same Domain
  comment: True when both signals come from one domain (often expected)
- name: description
  expr: description
  display_name: Description
  comment: Plain-English description of the pattern
  synonyms:
  - pattern
measures:
- name: correlation
  expr: MAX(correlation)
  display_name: Correlation
  comment: Correlation coefficient (-1 to 1); select one pair and lead to read it
  synonyms:
  - r
  - correlation coefficient
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: observations
  expr: MAX(observations)
  display_name: Observations (days)
  comment: Number of days used
  synonyms:
  - sample size
  - days
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: patterns
  expr: COUNT(1)
  display_name: Patterns
  comment: Number of signal pairs and leads
  synonyms:
  - pairs
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
""",
"mv_forecast": r"""
version: '1.1'
comment: 'Latest ai_forecast: expected value and range for today and the next 7 days, per domain, for incidents logged and DEFCON. An expectation, not a fact.'
source: '{T}.gold_forecast_latest'
dimensions:
- name: metric
  expr: metric
  display_name: Metric
  comment: incidents (logged per day) or defcon
  synonyms:
  - measure
- name: domain
  expr: domain
  display_name: Domain
  comment: CDC, DBR, INSIDER, CTPS, DLP, or FUSION (DEFCON only)
  synonyms:
  - area
- name: forecast_date
  expr: forecast_date
  display_name: Forecast Date
  comment: GMT day being forecast
  synonyms:
  - date
  - day
  - next week
  format:
    type: date
    date_format: year_month_day
measures:
- name: forecast
  expr: AVG(forecast)
  display_name: Forecast
  comment: Expected value for the day
  synonyms:
  - expected
  - prediction
  - projected
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: forecast_lower
  expr: AVG(lower)
  display_name: Forecast Lower
  comment: Lower end of the expected range (90% by default)
  synonyms:
  - minimum expected
  - low estimate
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: forecast_upper
  expr: AVG(upper)
  display_name: Forecast Upper
  comment: Upper end of the expected range
  synonyms:
  - maximum expected
  - high estimate
  - worst case
  format:
    type: number
    decimal_places:
      type: max
      places: 2
""",
"mv_outlook": r"""
version: '1.1'
comment: 'DEFCON outlook for the next 7 days per domain and FUSION, from ai_forecast: highest expected band, worst-case band and first day expected to reach Elevated or High.'
source: '{T}.gold_outlook'
dimensions:
- name: domain
  expr: domain
  display_name: Domain
  comment: CDC, DBR, INSIDER, CTPS, DLP or FUSION
  synonyms:
  - area
  - overall
- name: outlook_band
  expr: outlook_band
  display_name: Outlook Band
  comment: Highest DEFCON band expected over the coming days
  synonyms:
  - expected level
  - outlook
  - forecast band
- name: worst_case_band
  expr: worst_case_band
  display_name: Worst-case Band
  comment: Band reached by the upper end of the range
  synonyms:
  - worst case
measures:
- name: max_forecast_defcon
  expr: MAX(max_forecast)
  display_name: Highest Expected DEFCON
  comment: Highest forecast DEFCON over the horizon
  synonyms:
  - peak forecast
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: max_upper_defcon
  expr: MAX(max_upper)
  display_name: Worst-case DEFCON
  comment: Highest upper-range DEFCON over the horizon
  synonyms:
  - worst case defcon
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: first_elevated_date
  expr: MIN(first_elevated_date)
  display_name: First Elevated Date
  comment: First day the forecast is above 4 (Elevated)
  synonyms:
  - when elevated
  format:
    type: date
    date_format: year_month_day
- name: first_high_date
  expr: MIN(first_high_date)
  display_name: First High Date
  comment: First day the forecast is above 7 (High)
  synonyms:
  - when high
  format:
    type: date
    date_format: year_month_day
""",
"mv_forecast_check": r"""
version: '1.1'
comment: 'For each completed day: actual vs the range forecast that morning (Above range / Below range / Within range). Above range is an early warning that a domain is busier than normal.'
source: '{T}.gold_forecast_check'
dimensions:
- name: metric
  expr: metric
  display_name: Metric
  comment: incidents or defcon
- name: domain
  expr: domain
  display_name: Domain
  comment: CDC, DBR, INSIDER, CTPS, DLP or FUSION
  synonyms:
  - area
- name: check_date
  expr: check_date
  display_name: Check Date
  comment: GMT day checked
  synonyms:
  - date
  - day
  format:
    type: date
    date_format: year_month_day
- name: status
  expr: status
  display_name: Status
  comment: Above range, Below range or Within range
  synonyms:
  - above forecast
  - unusual
  - anomaly
measures:
- name: days_checked
  expr: COUNT(1)
  display_name: Days Checked
  comment: Number of series-days checked
  synonyms:
  - checks
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: days_above_range
  expr: COUNT(1) FILTER (WHERE status = 'Above range')
  display_name: Days Above Range
  comment: Series-days busier than the expected range
  synonyms:
  - above forecast
  - anomalies
  - unusual days
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: actual
  expr: SUM(actual)
  display_name: Actual
  comment: Actual value (sum across the selection)
  synonyms:
  - observed
  format:
    type: number
    decimal_places:
      type: max
      places: 2
- name: expected
  expr: SUM(forecast)
  display_name: Expected
  comment: Forecast value (sum across the selection)
  synonyms:
  - forecast
  format:
    type: number
    decimal_places:
      type: max
      places: 2
""",
"mv_email_dlp": r"""
version: '1.1'
comment: Emails quarantined by Proofpoint in the SC-DLP folder (one row per alert). Not the same measure as the Proofpoint regulation-alert volume used in DLP DEFCON.
source: '{T}.silver_proofpoint_alert'
dimensions:
- name: severity
  expr: severity
  display_name: Severity
  comment: High, Medium or Low
  synonyms:
  - priority
- name: alert_date
  expr: DATE(Incident_Date_Time)
  display_name: Alert Date
  comment: GMT date of the alert
  synonyms:
  - date
  - day
  format:
    type: date
    date_format: year_month_day
- name: alert_hour
  expr: DATE_TRUNC('HOUR', Incident_Date_Time)
  display_name: Alert Hour
  comment: GMT hour of the alert
  synonyms:
  - hour
measures:
- name: quarantined_emails
  expr: COUNT(1)
  display_name: Quarantined Emails
  comment: Emails quarantined in the SC-DLP folder
  synonyms:
  - email DLP
  - SC-DLP alerts
  - Proofpoint quarantine
  - blocked emails
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
- name: high_quarantined_emails
  expr: COUNT(1) FILTER (WHERE severity = 'High')
  display_name: High-Severity Quarantined Emails
  comment: Quarantined emails with High severity
  synonyms:
  - high email DLP
  format:
    type: number
    decimal_places:
      type: exact
      places: 0
""",
}

import re as _re
created, skipped = [], []
for name, yml in METRIC_VIEWS.items():
    src = _re.search(r"source: (\S+)", yml).group(1)
    if src.startswith("{T}.") and not spark.catalog.tableExists(src.replace("{T}", T)):
        skipped.append(name); print(f"skipped {name}: {src.replace('{T}.', '')} not built yet (run 05_correlation / 06_outlook, then re-run this notebook)")
        continue
    spark.sql(f"""
    CREATE OR REPLACE VIEW {name}
    WITH METRICS
    LANGUAGE YAML
    AS $$
{yml.replace("{T}", T)}
    $$
    """)
    created.append(name); print(f"metric view {name} created")
print(f"{len(created)} metric views created, {len(skipped)} skipped")

# COMMAND ----------

# MAGIC %md
# MAGIC ## 3. Check each metric view
# MAGIC Metric views are queried with `MEASURE()`. Each query below should return rows.

# COMMAND ----------

checks = {
  "mv_incidents":         "SELECT domain, MEASURE(open_incidents) AS open, MEASURE(high_plus_incidents) AS critical_high FROM mv_incidents GROUP BY ALL ORDER BY domain",
  "mv_defcon_live":       "SELECT domain, MEASURE(current_defcon) AS defcon, MEASURE(current_band) AS band, MEASURE(current_reason) AS reason FROM mv_defcon_live WHERE defcon_date = current_date() GROUP BY ALL ORDER BY domain",
  "mv_defcon_daily":      "SELECT defcon_date, MEASURE(defcon_score) AS fusion FROM mv_defcon_daily WHERE domain = 'FUSION' AND defcon_date >= date_sub(current_date(), 7) GROUP BY ALL ORDER BY defcon_date",
  "mv_dbr_response":      "SELECT risk_rating, MEASURE(mean_hours_to_first_email) AS hours, MEASURE(cases_closed) AS cases FROM mv_dbr_response GROUP BY ALL",
  "mv_alerts":            "SELECT rule, level, MEASURE(alerts) AS alerts FROM mv_alerts GROUP BY ALL ORDER BY alerts DESC",
  "mv_exposure_findings": "SELECT business_unit, MEASURE(critical_open_findings) AS critical_open FROM mv_exposure_findings GROUP BY ALL",
  "mv_exposure_hunts":    "SELECT impact, MEASURE(hunts) AS hunts FROM mv_exposure_hunts GROUP BY ALL",
  "mv_proofpoint_regulation": "SELECT alert_date, MEASURE(regulation_alerts) AS regulation_alerts FROM mv_proofpoint_regulation WHERE alert_date >= date_sub(current_date(), 7) GROUP BY ALL ORDER BY alert_date",
  "mv_email_dlp":         "SELECT alert_date, MEASURE(quarantined_emails) AS emails, MEASURE(high_quarantined_emails) AS high FROM mv_email_dlp WHERE alert_date >= date_sub(current_date(), 7) GROUP BY ALL ORDER BY alert_date",
}
checks.update({
  "mv_incident_links":     "SELECT link_type, domain_pair, MEASURE(links) AS links FROM mv_incident_links GROUP BY ALL ORDER BY links DESC",
  "mv_incident_clusters":  "SELECT story, MEASURE(clusters) AS clusters, MEASURE(open_clusters) AS open FROM mv_incident_clusters GROUP BY ALL ORDER BY clusters DESC LIMIT 10",
  "mv_signal_correlation": "SELECT signal_a, signal_b, lead_days, MEASURE(correlation) AS r FROM mv_signal_correlation WHERE NOT same_domain AND lead_days > 0 GROUP BY ALL ORDER BY abs(r) DESC LIMIT 10",
  "mv_forecast":           "SELECT domain, forecast_date, MEASURE(forecast) AS expected, MEASURE(forecast_lower) AS low, MEASURE(forecast_upper) AS high FROM mv_forecast WHERE metric = 'defcon' GROUP BY ALL ORDER BY domain, forecast_date",
  "mv_outlook":            "SELECT domain, outlook_band, worst_case_band, MEASURE(first_high_date) AS first_high FROM mv_outlook GROUP BY ALL",
  "mv_forecast_check":     "SELECT status, MEASURE(days_checked) AS days FROM mv_forecast_check GROUP BY ALL",
})
for name, q in checks.items():
    if name not in created:
        continue
    print(f"--- {name}")
    display(spark.sql(q))

# COMMAND ----------

# MAGIC %md
# MAGIC ## 4. In Catalog Explorer (no code)
# MAGIC These parts of the semantic layer are set up in the UI:
# MAGIC
# MAGIC 1. **Certify** the metric views (Catalog Explorer → metric view → *Certify*), so Genie and Genie One treat them as the trusted source.
# MAGIC 2. **Domain:** if Unity Catalog domains are enabled in this workspace, create *Fusion Cyber Resilience* and add the metric views, Silver and Gold tables.
# MAGIC 3. **Glossary pages:** if Pages / Genie Ontology (preview) are enabled, add pages for DEFCON & bands, the severity ladder (Critical > High > Medium > S@R > Low), True Positive, Open vs Closed, and each domain, linking to the metric views.
# MAGIC
# MAGIC Next: build the **Genie Agent** on these metric views, then the dashboard.
