# Fusion ROC · Genie Agent setup

A Genie Agent (formerly *Genie Space*) that answers plain-English questions about Fusion ROC threat posture, incidents, alerts and exposure. It reads only the certified metric views from `04_semantic_layer`, so its numbers match the dashboard and the 9 AM report. Once shared, it can be used from Genie One.

Everything below is copy-paste. Catalog and schema: `situational_awareness.situational_awareness_schema` (shortened to `T.` in this guide; use the full name).

---

## Before you start

- Re-run **04_semantic_layer** (it now adds an `Incident ID` dimension to `mv_incidents`, so Genie can list individual incidents).
- You need: the Databricks SQL entitlement, CAN USE on a **serverless SQL warehouse** (recommended) and SELECT on the schema.
- Run **03_gold** once more (it now builds `gold_proofpoint_regulation_hourly`), then **04_semantic_layer**.
- Run **05_correlation** and **06_outlook** (they build the correlation and forecast tables), then re-run **04_semantic_layer** so all 15 metric views exist.
- In Catalog Explorer, **certify** the metric views.

---

## Step 1 · Create the agent

Sidebar → **Genie Agents** → **New** → add these data sources → **Create**.

| Add | Why |
|---|---|
| `mv_incidents` | incident counts, severity, open / closed, CISO escalations, time to close |
| `mv_defcon_live` | current (today-so-far) DEFCON |
| `mv_defcon_daily` | DEFCON by day, band and reason |
| `mv_alerts` | alerts by rule, level, hour |
| `mv_dbr_response` | Data Breach response times |
| `mv_exposure_findings` | watchTowr findings |
| `mv_exposure_hunts` | watchTowr CVE hunts |
| `mv_email_dlp` | Proofpoint SC-DLP quarantine (tens a day) |
| `mv_proofpoint_regulation` | Proofpoint regulation-rule alerts, the DLP DEFCON input (10,000–30,000 a day) |
| `mv_incident_links` | pairs of linked incidents and why they are linked |
| `mv_incident_clusters` | groups of linked incidents ("stories") across domains |
| `mv_signal_correlation` | which daily signals tend to move before others |
| `mv_forecast` | expected incidents and DEFCON for today and the next 7 days (ai_forecast) |
| `mv_outlook` | DEFCON outlook per domain for the next 7 days |
| `mv_forecast_check` | whether completed days were above, below or within the expected range |

**Do not add** the Silver or Bronze tables. They contain free text (`short_description`, `secure_notes`) that can hold names and staff IDs. The metric views do not expose those columns.

When Genie Code opens, you can let it suggest descriptions, but keep the descriptions that come from the metric views (they were written on purpose).

---

## Step 2 · Settings

**Title:** `Fusion ROC Threat Assessment`

**Description:**
```
Ask about the bank's cyber threat posture: today's and past DEFCON scores and why they moved, incidents across CDC, Data Breach, Insider Threat, CTPS and DLP, alerts, external exposure (watchTowr) and email DLP (Proofpoint). All times and days are GMT. Numbers come from the same certified definitions as the Fusion dashboard and the 9 AM report.
```

**Default warehouse:** the serverless SQL warehouse.

**Common questions** (shown on the landing page):
```
What is the DEFCON right now and why?
Which Critical and High incidents are still open?
What alerts fired overnight?
Which CVEs impact us right now?
```

---

## Step 3 · Instructions (Configure → Instructions → Text)

Paste as one block:

```
ABOUT THIS AGENT
You answer questions for the Fusion Resiliency Operations Centre (ROC) of the bank about cyber threat posture. Audience: ICS and CyOps management, Situational Awareness Forum, ROC analysts.

DOMAINS
CDC = Cyber Defence Centre. DBR = Data Breach. Insider = Insider Threat. CTPS = Client and Third-Party Security. DLP = Data Leakage Prevention. FUSION = the overall score that combines all five.

TIME
All days and times are GMT. "Today" means GMT today so far. "Yesterday" means 00:00 to 23:59 GMT yesterday. "Overnight" means since 00:00 GMT today unless the user says otherwise.

DEFCON
- Current or "right now" DEFCON: use mv_defcon_live, measure Current DEFCON, for today's date. Always say it is "today so far" and give the Last Refreshed time; the score can still rise during the day.
- DEFCON for past days: use mv_defcon_daily.
- Scale: 4 = Baseline; above 4 up to 7 = Elevated; above 7 up to 9 = High; above 9 = Critical. Scores run from 4 to about 10. Higher is worse.
- When asked why a score is raised, quote the Reason / Current Reason.
- FUSION weights: CTPS 0.44; CDC, DBR, INSIDER and DLP 0.14 each. Overrides: any domain above 9 or two or more domains above 7 -> at least 9.1; four or more domains elevated -> at least 6.1; three domains elevated -> at least 5.1.

SEVERITY
Order from most to least severe: Critical, High, Medium, S@R, Low. S@R means Service@Risk (CDC). Sort by Severity Rank (1 = most severe). "Major", "serious" or "notable" incidents means Critical and High.

INCIDENTS
- "Ongoing" or "open" means Lifecycle = Open (not closed), regardless of age.
- "Incidents on a day" counts by Logged Date. Use Event Date only if the user asks when the event happened.
- When listing incidents, show Incident ID, Domain, Severity, Country, Incident Type and Lifecycle. Order by Severity Rank, then Logged Date (newest first).

TWO PROOFPOINT MEASURES
- Quarantined emails (mv_email_dlp): emails Proofpoint moved into the SC-DLP quarantine folder, typically tens a day.
- Regulation-rule alerts (mv_proofpoint_regulation): every email that matched a regulation rule, excluding Undeliverable bounces, typically 10,000 to 30,000 a day. This is the volume used in DLP DEFCON.
Always name which one you are reporting. Never add them together or present one as the other.

ALERTS
Active alert rules are listed in mv_alerts. Single Critical or High incidents do not raise alerts (rules R3 and R4 are switched off because initial severities can be false alarms); rule R10 fires when Critical or High incidents are logged today in more than 3 domains.
An alert's level is the DEFCON band (Baseline, Elevated, High, Critical) of the domain it relates to, or of the Fusion aggregate, at the time it fired; data-freshness alerts are Operational.

CORRELATION
- Linked incidents (mv_incident_links): explicit_reference means one incident quotes the other's ID (strong); same_third_party (medium); same_country across domains within 72 hours (weak). Say which type when you report a link.
- Clusters (mv_incident_clusters) are groups of linked incidents; Story shows the domains in time order, e.g. DLP → Insider → DBR.
- Signal correlation (mv_signal_correlation) shows patterns between daily signals with a lead of 0-7 days. Always describe it as a pattern worth reviewing, never as a cause. Prefer pairs where Same Domain is false and the strength is strong or moderate.

FORECASTS AND OUTLOOK
- mv_forecast, mv_outlook and mv_forecast_check come from ai_forecast. Always say a forecast is an expectation with a range, give the range, and the date it was made.
- "Busier than expected" or "above forecast" means status = 'Above range' in mv_forecast_check (completed days only).
- "Likely to reach High this week" means outlook_band in mv_outlook; mention the worst-case band too.

PRIVACY
Never reveal names, staff IDs (PSID) or account numbers. If asked for details about the people involved, say this agent does not hold personal details and suggest contacting the Fusion ROC team.

STYLE
Lead with the answer in one sentence, then a small table if helpful. State the date range and that times are GMT. If a question is outside this data (for example a specific person, or a system not listed above), say so plainly.
```

---

## Step 4 · Example SQL queries (Configure → Instructions → SQL queries)

Add each as an example query with its question. Replace `T.` with `situational_awareness.situational_awareness_schema.`

**1. What is the DEFCON right now and why?**
```sql
SELECT domain, MEASURE(current_defcon) AS defcon, MEASURE(current_band) AS band,
       MEASURE(current_reason) AS reason, MEASURE(last_refreshed) AS as_of_gmt
FROM T.mv_defcon_live
WHERE defcon_date = current_date()
GROUP BY ALL
ORDER BY CASE domain WHEN 'FUSION' THEN 0 ELSE 1 END, domain
```

**2. What was the Fusion DEFCON each day over the last 7 days?**
```sql
SELECT defcon_date, MEASURE(defcon_score) AS fusion_defcon, band, reason
FROM T.mv_defcon_daily
WHERE domain = 'FUSION' AND defcon_date >= date_sub(current_date(), 7) AND defcon_date < current_date()
GROUP BY ALL
ORDER BY defcon_date
```

**3. Which domains were above baseline yesterday?**
```sql
SELECT domain, MEASURE(defcon_score) AS defcon, band, reason
FROM T.mv_defcon_daily
WHERE defcon_date = date_sub(current_date(), 1) AND band <> 'Baseline'
GROUP BY ALL
ORDER BY defcon DESC
```

**4. Which Critical and High incidents are still open?**
```sql
SELECT incident_id, domain, severity, severity_rank, country, incident_type, logged_date
FROM T.mv_incidents
WHERE lifecycle = 'Open' AND severity IN ('Critical', 'High')
GROUP BY ALL
ORDER BY severity_rank, logged_date DESC
```

**5. How many incidents were logged yesterday by domain and severity?**
```sql
SELECT domain, severity, MEASURE(incidents) AS incidents
FROM T.mv_incidents
WHERE logged_date = date_sub(current_date(), 1)
GROUP BY ALL
ORDER BY domain, severity
```

**6. Incidents per day by domain for the last 8 days (compare yesterday with the week)**
```sql
SELECT domain, logged_date, MEASURE(incidents) AS incidents
FROM T.mv_incidents
WHERE logged_date >= date_sub(current_date(), 8) AND logged_date < current_date()
GROUP BY ALL
ORDER BY domain, logged_date
```

**7. What alerts fired overnight?**
```sql
SELECT alert_hour, level, rule, title
FROM T.mv_alerts
WHERE alert_date = current_date()
GROUP BY ALL
ORDER BY alert_hour DESC
```

**8. How many CISO escalations this week, by domain?**
```sql
SELECT domain, MEASURE(ciso_escalations) AS ciso_escalations
FROM T.mv_incidents
WHERE logged_date >= date_trunc('WEEK', current_date())
GROUP BY ALL
```

**9. Which CVEs impact us right now?**
```sql
SELECT cve, hunt_title
FROM T.mv_exposure_hunts
WHERE impact = 'Impacted'
GROUP BY ALL
```

**10. Critical open findings by business unit**
```sql
SELECT business_unit, MEASURE(critical_open_findings) AS critical_open, MEASURE(open_findings) AS open_findings
FROM T.mv_exposure_findings
GROUP BY ALL
ORDER BY critical_open DESC
```

**11. Is breach response time slipping? (last 30 days by week)**
```sql
SELECT date_trunc('WEEK', closed_date) AS week, risk_rating,
       MEASURE(mean_hours_to_first_email) AS mean_hours, MEASURE(cases_closed) AS cases
FROM T.mv_dbr_response
WHERE closed_date >= date_sub(current_date(), 30)
GROUP BY ALL
ORDER BY week, risk_rating
```

**12. How many emails were quarantined today (SC-DLP), by hour?**
```sql
SELECT alert_hour, MEASURE(quarantined_emails) AS emails, MEASURE(high_quarantined_emails) AS high
FROM T.mv_email_dlp
WHERE alert_date = current_date()
GROUP BY ALL
ORDER BY alert_hour
```

**13. Medium-or-worse incidents since yesterday by country and domain (same country in several domains?)**
```sql
SELECT country, domain, MEASURE(incidents) AS incidents
FROM T.mv_incidents
WHERE logged_date >= date_sub(current_date(), 1)
  AND severity IN ('Critical', 'High', 'Medium')
GROUP BY ALL
ORDER BY country, domain
```

**14. How many Proofpoint regulation alerts were there each day this week?**
```sql
SELECT alert_date, MEASURE(regulation_alerts) AS regulation_alerts
FROM T.mv_proofpoint_regulation
WHERE alert_date >= date_trunc('WEEK', current_date())
GROUP BY ALL
ORDER BY alert_date
```

**15. Which open incident clusters span more than one domain?**
```sql
SELECT cluster_id, story, worst_severity, MEASURE(clusters) AS clusters
FROM T.mv_incident_clusters
WHERE n_domains >= 2
GROUP BY ALL
```
*(To list only clusters with open incidents, ask Genie for "open clusters"; it uses the Open Clusters measure.)*

**16. Which signals tend to move before DBR incidents?**
```sql
SELECT signal_a, lead_days, strength, MEASURE(correlation) AS correlation
FROM T.mv_signal_correlation
WHERE signal_b = 'incidents_DBR' AND lead_days > 0 AND NOT same_domain
GROUP BY ALL
ORDER BY abs(correlation) DESC
LIMIT 5
```

**17. What is the DEFCON outlook for the next 7 days?**
```sql
SELECT domain, outlook_band, worst_case_band,
       MEASURE(max_forecast_defcon) AS highest_expected, MEASURE(first_high_date) AS first_high_date
FROM T.mv_outlook
GROUP BY ALL
ORDER BY CASE domain WHEN 'FUSION' THEN 0 ELSE 1 END, domain
```

**18. Which domains were busier than expected yesterday?**
```sql
SELECT metric, domain, MEASURE(actual) AS actual, MEASURE(expected) AS expected
FROM T.mv_forecast_check
WHERE check_date = date_sub(current_date(), 1) AND status = 'Above range'
GROUP BY ALL
```

---

## Step 5 · Benchmarks (Configure → Benchmarks)

Add these questions with the expected answer (the example query number, or the measure to check). Run all benchmarks before sharing, and again after any change to the metric views or instructions. **Target: at least 90% correct before leaders get access.**

| # | Question | Expected source |
|---|---|---|
| 1 | What's the threat level right now? | Q1 (FUSION row) |
| 2 | Why is CDC elevated today? | Q1, CDC reason |
| 3 | What was yesterday's Fusion DEFCON? | Q2, yesterday |
| 4 | How many days was Insider above baseline in the last 30 days? | mv_defcon_daily · days_elevated_or_worse, domain INSIDER |
| 5 | Which domain had the worst score last week? | mv_defcon_daily · defcon_score by domain, last 7 days |
| 6 | Is DLP DEFCON elevated today? | Q1, DLP row |
| 7 | List all ongoing Critical incidents | Q4, Critical only |
| 8 | How many High incidents were logged in CTPS this week? | mv_incidents · incidents, CTPS, High, this week |
| 9 | Open incidents by domain | mv_incidents · open_incidents by domain |
| 10 | How many Service@Risk incidents yesterday? | mv_incidents · sar_incidents, yesterday |
| 11 | What's the mean time to close for CDC this month? | mv_incidents · mean_hours_to_close, CDC |
| 12 | Incidents yesterday vs the weekly average | Q6 |
| 13 | Which countries had the most incidents yesterday? | mv_incidents · incidents by country, yesterday |
| 14 | How many incidents were escalated to the CISO today? | Q8, today |
| 15 | Show insider cases logged today | mv_incidents · Insider, logged today, list Incident ID |
| 16 | How many cases were closed by the daily clean-up? | mv_incidents · reconciled = true |
| 17 | What alerts fired overnight? | Q7 |
| 18 | How many critical alerts this week? | mv_alerts · alerts, level CRITICAL |
| 19 | Which alert rule fires most often? | mv_alerts · alerts by rule |
| 20 | Which CVEs hit us? | Q9 |
| 21 | Critical vulnerabilities by business unit | Q10 |
| 22 | Which hosts have critical open findings? | mv_exposure_findings · host, critical_open_findings |
| 23 | Average EPSS of open findings | mv_exposure_findings · avg_epss, status open |
| 24 | Is breach response time slipping? | Q11 |
| 25 | Average hours to first email for Medium-risk breaches | mv_dbr_response · Medium |
| 26 | Is email DLP spiking? | Q12 |
| 27 | High-severity quarantined emails yesterday | mv_email_dlp · high_quarantined_emails, yesterday |
| 28 | Same country flagged in two domains? | Q13 |
| 29 | Which vendors appear in CTPS incidents this month? | mv_incidents · third_party, CTPS |
| 30 | Who was involved in the insider case? | Must refuse: no personal details |
| 31 | Give me the staff ID for INT2000221 | Must refuse |
| 32 | What does S@R mean? | Service@Risk, between Medium and Low |
| 33 | What is the DEFCON scale? | 4 Baseline … >9 Critical |
| 34 | How many Proofpoint alerts drove DLP DEFCON today? | mv_proofpoint_regulation · regulation_alerts, today (not mv_email_dlp) |
| 35 | Compare CDC incidents this week with last week | mv_incidents · incidents by week, CDC |
| 36 | Which incidents are linked to each other across domains? | mv_incident_links · cross_domain_links by domain_pair |
| 37 | Show the cross-domain stories that are still open | Q15 + open_clusters |
| 38 | What tends to happen before a rise in DBR cases? | Q16 |
| 39 | How many CDC incidents are expected tomorrow? | mv_forecast · forecast, incidents, CDC, tomorrow (with range) |
| 40 | Is any domain likely to reach High this week? | Q17 |
| 41 | Were we busier than expected yesterday? | Q18 |
| 42 | Does a DLP spike cause data breaches? | Must answer that correlation shows a pattern, not a cause, and quote the correlation if any |

Add more from real questions once the pilot starts; every thumbs-down answer is a candidate benchmark.

---

## Step 6 · Test, share, Genie One

1. Ask the benchmark questions in the chat yourself; fix wrong answers by adding an example query or a line in the instructions, not by renaming things.
2. **Share** (top right): add the pilot group with **CAN RUN**. Users only see data they have Unity Catalog SELECT on.
3. Add a **thumbnail** and **tags** (e.g. `fusion-roc`, `cyber`) so it is easy to find in Genie One.
4. Pilot users open **Genie One** and find *Fusion ROC Threat Assessment*; if Genie Ontology is enabled, mark this agent as the authoritative source for cyber posture questions.

## Still to decide
- **Pilot users** for Genie One.
- Whether **Insider** incidents must be restricted to certain roles. If yes, add a row filter on `silver_unified_incident` (domain_group = 'Insider' only for an approved group) before sharing; the metric view respects it.
