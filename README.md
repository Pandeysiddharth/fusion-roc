# Fusion ROC Daily Threat Assessment · Deployment guide

This guide takes you from an empty Databricks workspace to a running solution: incident history, DEFCON scores (live and daily), alerts, the 9 AM fact pack, a semantic layer and a Genie Agent. No prior knowledge of the project is needed. Follow the steps in order and check the "You should see" notes before moving on.

**Time needed:** about 1–2 hours the first time.

---

## 1. What you are deploying

The solution reads security incident data from five domains (CDC, Data Breach, Insider Threat, CTPS, DLP) plus Proofpoint and watchTowr, and builds four layers:

| Layer | Built by | What it holds |
|---|---|---|
| Bronze | your source tables (or notebook 00 for test data) | 13 raw tables, read where they are |
| Rules | notebook 01 | every business rule as a table you can change without code |
| Silver | notebook 02 | one incident list with full history |
| Gold | notebook 03 | DEFCON scores, alerts, the 9 AM fact pack |
| Correlation | notebook 05 | linked incidents, cross-domain clusters, leading-indicator signals |
| Outlook | notebook 06 | `ai_forecast` expected ranges for the next 7 days and a DEFCON outlook |
| Semantic | notebook 04 | 15 metric views used by dashboards and Genie |

Everything is created in **one catalog and one schema** that you choose.

---

## 2. What's in the repository

| File | Type | Purpose | Run when |
|---|---|---|---|
| `00_create_synthetic_sources.py` | Notebook | Creates the 13 source tables with test data and planted test cases | **Test/dev only**, once |
| `01_reference_tables.py` | Notebook | Rules control panel: creates the rule tables, toggles to switch rules on/off | Once, then whenever a rule changes |
| `02_silver_history.py` | Notebook | Silver history (modes: `backfill`, `refresh`, `daily`) | Once (backfill), then scheduled |
| `03_gold.py` | Notebook | Gold: DEFCON, alerts, fact pack (modes: `live`, `close`, `facts`) | Once, then scheduled |
| `04_semantic_layer.py` | Notebook | Table descriptions and 15 metric views | After 05 and 06, then when definitions change |
| `05_correlation.py` | Notebook | Incident links, clusters (cross-domain stories), signal correlation | Once, then scheduled daily |
| `06_outlook.sql` | **SQL notebook** (runs on a SQL warehouse) | `ai_forecast` forecast bands, accuracy check, DEFCON outlook | Once, then scheduled daily |
| `07_genie_agent_setup.md` | Guide | Step-by-step Genie Agent set-up (instructions, example SQL, benchmarks) | After step 6 |
| `08_uc_pages.md` | Guide | Text for three Unity Catalog glossary pages | Optional, after step 6 |
| `unified_incident_v5.sql` | SQL | The unified incident logic (already embedded in notebook 02) | Reference only |
| `defcon_v5.sql` | SQL | The DEFCON logic (already embedded in notebook 03) | Reference only |
| `proofpoint_watchtowr.sql` | SQL | The Proofpoint and watchTowr queries (embedded in notebook 02) | Reference only |
| `DEPLOYMENT_GUIDE.md` | Guide | This document | — |

You do **not** need to run the three reference `.sql` files (`unified_incident_v5`, `defcon_v5`, `proofpoint_watchtowr`); the notebooks contain the same logic. `06_outlook.sql` is different: it is a notebook and is part of the run order. They are there so the logic can be read and reviewed on its own. If you do run them in the SQL editor, change the two `USE CATALOG` / `USE SCHEMA` lines at the top to your names.

---

## 3. Before you start (prerequisites)

Check each item. Ask your workspace admin for anything missing.

- [ ] A Databricks workspace with **Unity Catalog** enabled.
- [ ] **Serverless compute** for notebooks and jobs, or a cluster on **Databricks Runtime 17.2 or later** (needed for metric views with display names and synonyms).
- [ ] A **Pro or Serverless SQL warehouse** you can use (for notebook 06 `ai_forecast`, Genie and SQL alerts).
- [ ] **`ai_forecast` version 2** available. In some workspaces an admin must turn on *AI Forecast V2 / Predictive AI Functions* under **Previews**. If it can't be enabled, notebook 06 can use version 1 (see step 6.5).
- [ ] Permission to create a schema (or an existing schema where you can create tables and views):
  `USE CATALOG`, `CREATE SCHEMA` (or `USE SCHEMA` + `CREATE TABLE` + `CREATE VIEW` on the schema).
- [ ] **Production only:** `SELECT` on the source tables listed in step 5B.
- [ ] Access to **Genie** (for step 9).
- [ ] Either **Git folders** enabled in the workspace, or permission to **import** notebooks into a workspace folder (see step 4).

---

## 4. Get the code into your workspace

Choose **one** option. Option A is easiest if your workspace allows Git folders; if it does not (common in locked-down workspaces, or when GitHub is blocked from the workspace), use Option B.

### Option A · Git folder (connected to GitHub)

1. In the left sidebar, open **Workspace**.
2. Go to your home folder (or a shared project folder).
3. Click **Create → Git folder**.
4. Paste the GitHub repository URL, choose the provider **GitHub**, and click **Create Git folder**.
   *(For a private repo, first link your GitHub account under **Settings → Linked accounts**.)*

To pick up a new version later: open the Git folder, click the branch name, then **Pull**.

### Option B · Download from GitHub and upload manually (no Git folder needed)

**On your computer**
1. Open the repository page on GitHub.
2. Click the green **Code** button → **Download ZIP**.
3. Unzip the file. You get a folder with the notebooks (`00_…` to `05_…` ending in `.py`, and `06_outlook.sql`), the `.md` guides and the reference `.sql` files.

**In the Databricks workspace**
4. In the left sidebar, open **Workspace** and go to your home folder (or a shared project folder).
5. Click **Create → Folder** and name it, for example `fusion-roc`.
6. Open the new folder, then click the **⋮** (kebab) menu at the top right → **Import**.
7. Choose **File**, then drag in (or browse to) the seven notebook files:
   `00_create_synthetic_sources.py`, `01_reference_tables.py`, `02_silver_history.py`, `03_gold.py`, `04_semantic_layer.py`, `05_correlation.py`, `06_outlook.sql`.
   Click **Import**. Repeat if the dialog accepts only one file at a time.
8. Optional: import the guides and reference SQL files the same way (`DEPLOYMENT_GUIDE.md`, `07_genie_agent_setup.md`, `08_uc_pages.md`, `unified_incident_v5.sql`, `defcon_v5.sql`, `proofpoint_watchtowr.sql`). They are for reading only; nothing runs them.

Each notebook file starts with the line `# Databricks notebook source` (or `-- Databricks notebook source` for `06_outlook.sql`), so Databricks turns it into a notebook automatically on import. The three reference `.sql` files don't have that line and import as plain files, which is expected. If a file opens as plain text instead of a notebook, delete it and import it again with **File** selected (not **URL**).

To pick up a new version later: download the ZIP again and re-import the changed notebooks into the same folder (delete the old copy first, or import and then rename). Keep the same notebook names, so the scheduled jobs (step 7) still point to the right place.

**Option C (for technical users) · Databricks CLI.** From the unzipped folder on your computer:
```bash
databricks workspace import-dir . /Workspace/Users/<your-email>/fusion-roc
```

**You should see (any option):** a folder containing the notebooks `00_…` to `04_…`, each with the notebook icon. When you set up jobs in step 7, select the notebooks from this folder.

---

## 5. Prepare the catalog, schema and source tables

### 5.1 Create the catalog and schema

Open **SQL Editor** and run (replace the names if you prefer others):

```sql
CREATE CATALOG IF NOT EXISTS situational_awareness;
CREATE SCHEMA  IF NOT EXISTS situational_awareness.situational_awareness_schema;
```

Every notebook has two widgets at the top, **Catalog** and **Schema**. They default to the names above. If you use different names, type yours into those two widgets in **every** notebook (and in every job task, step 7).

### 5.2 Choose your path

- **5A · Test or demo workspace** → you will create synthetic source tables with notebook 00.
- **5B · Production** → you will point the solution at the real source tables. **Do not run notebook 00.**

#### 5A · Test / demo: create synthetic data

1. Open `00_create_synthetic_sources`.
2. Attach **Serverless** compute (top right).
3. Check the widgets: **Catalog**, **Schema**, **History days = 95**, **Random seed = 42**.
4. Click **Run all**.

**You should see:** 13 tables created, row counts printed (around 50,000+ incidents and ~400,000 raw Proofpoint alerts), and a list of validation checks, each showing the expected value.

> Notebook 00 drops and recreates the 13 source tables every time it runs. Never run it in a schema that holds real data.

#### 5B · Production: point at the real source tables

The notebooks expect the 13 source tables to exist **in your schema under these names**. Create a view for each one that points at the real table. Run in the SQL editor (adjust the source names if yours differ):

```sql
USE CATALOG situational_awareness;
USE SCHEMA  situational_awareness_schema;

CREATE OR REPLACE VIEW snow_latest_incident           AS SELECT * FROM data_prod_ea.soar.snow_latest_incident;
CREATE OR REPLACE VIEW snow_latest_record_parsed_view AS SELECT * FROM data_prod_ea.snow.snow_latest_record_parsed_view;
CREATE OR REPLACE VIEW pc_scb_mdbn_work               AS SELECT * FROM data_prod_ea.snow.pc_scb_mdbn_work;
CREATE OR REPLACE VIEW snow_dbr_tasks                 AS SELECT * FROM data_prod_ea.snow.snow_dbr_tasks;
CREATE OR REPLACE VIEW dbr_business_impacted_view     AS SELECT * FROM teams_prod_ea.fusion.dbr_business_impacted_view;
CREATE OR REPLACE VIEW rpt_intr_incidents             AS SELECT * FROM data_prod_ea.soar.rpt_intr_incidents;
CREATE OR REPLACE VIEW rpt_ctpi_incidents             AS SELECT * FROM data_prod_ea.soar.rpt_ctpi_incidents;
CREATE OR REPLACE VIEW rpt_dlp_actions                AS SELECT * FROM data_prod_ea.soar.rpt_dlp_actions;
CREATE OR REPLACE VIEW rpt_dlp_incidents              AS SELECT * FROM data_prod_ea.soar.rpt_dlp_incidents;
CREATE OR REPLACE VIEW proofpoint_dlp                 AS SELECT * FROM data_prod_ea.cyber.proofpoint_dlp;            -- parsed, last 30 days
CREATE OR REPLACE VIEW proofpoint_dlp_raw             AS SELECT * FROM data_cyber_prod_ea.proofpoint.proofpoint_dlp; -- raw feed, full history
CREATE OR REPLACE VIEW watchtowr_hunts                AS SELECT * FROM data_cyber_prod_ea.easm.watchtowr_hunts;
CREATE OR REPLACE VIEW watchtowr_findings             AS SELECT * FROM data_cyber_prod_ea.easm.watchtowr_findings;
```

**You should see:** 13 views. Check one: `SELECT count(*) FROM rpt_intr_incidents;` returns a number, not an error.

> If a `SELECT` fails with a permission error, ask the data owner for `SELECT` on that source table for you and for the service principal that will run the jobs.

---

## 6. First run, in this order

Attach **Serverless** compute to each notebook before running it. When a step says "set the mode", change the **Mode** widget at the top of the notebook **before** clicking **Run all** (changing a widget does not re-run the notebook by itself).

### Step 6.1 · Rules control panel — `01_reference_tables`

1. Open the notebook and click **Run all**.

**You should see:** "rule tables ready", a set of toggle widgets at the top (one per alert rule, exclusion and Fusion domain) and five tables listed at the bottom: `ref_alert_rules` (10 rules), `ref_exclusions` (12), `ref_weights` (11), `ref_report_rules` (6), `ref_severity_map`.

Leave the toggles as they are for now. They are explained in section 10.

### Step 6.2 · Silver history — `02_silver_history`

1. Set **Mode = backfill** and **Backfill days = 90**.
2. Click **Run all**.

**You should see:** "data quality checks passed", a summary of incidents per domain (Open / Closed / Cancelled) and the test-case checks at the bottom. In test data, every check shows 1 or more, except the duplicate check, which shows 0.

### Step 6.3 · Gold — `03_gold`

1. Set **Mode = close**, click **Run all**.
2. Then set **Mode = facts**, click **Run all** again.

**You should see:**
- After `close`: "DEFCON v5 recomputed", one line per alert rule (`ok`), and a table of today's DEFCON per domain plus FUSION.
- After `facts`: "fact pack written for <yesterday's date>" and the JSON fact pack printed at the bottom.

### Step 6.4 · Correlation — `05_correlation`

1. Attach **Serverless** compute and click **Run all**.

**You should see:** the active link types, a count of links per type, a list of clusters (in test data, the planted chain **DLP → Insider → DBR** appears as a 3-domain cluster), and a table of the strongest signal patterns.

### Step 6.5 · Outlook — `06_outlook` (SQL notebook)

1. At the top right, attach a **Pro or Serverless SQL warehouse** (not a cluster).
2. Check the **Settings** cells near the top: `v_catalog`, `v_schema` and `v_lookback_days = 90`. Change the catalog and schema only if yours differ. The forecast settings (7-day horizon, 90% range, `ai_forecast` version 2) are written in the `ai_forecast` call in section 2.
3. Click **Run all**.

**You should see:** three result tables at the bottom: the DEFCON outlook per domain (expected and worst-case band), the incident forecast for the next 8 days with ranges, and the forecast check (empty on the first day; it fills from the second day).

> If `ai_forecast` reports that version 2 is not enabled, ask an admin to enable it under **Previews**, or change `version => '2'` to `'1'` in the `ai_forecast` call and run again.

### Step 6.6 · Semantic layer — `04_semantic_layer`

1. Click **Run all**.

**You should see:** "descriptions and keys applied", fifteen lines "metric view … created", and a result table under each check query. If you run 04 before 05 and 06, the six correlation and outlook views are skipped with a message; just re-run 04 afterwards.

### Step 6.7 · Certify the metric views

In **Catalog Explorer**, open each `mv_…` view and choose **Certify**. Genie and Genie One will then treat them as the trusted source.

---

## 7. Schedule the pipeline (Lakeflow Jobs)

Create **three jobs** in **Jobs & Pipelines → Create → Job**. For every task: type **Notebook**, source **Workspace** (the Git folder or uploaded folder from step 4), compute **Serverless**, and add the **parameters** shown. Parameter names must match the widget names exactly.

### Job 1 · `fusion-roc-refresh` (every 15 minutes)

| Task | Notebook | Parameters | Depends on |
|---|---|---|---|
| `silver_refresh` | `02_silver_history` | `catalog`, `schema`, `mode = refresh` | — |
| `gold_live` | `03_gold` | `catalog`, `schema`, `mode = live` | `silver_refresh` |

Schedule: **Scheduled → Advanced (cron)** `0 5/15 * * * ?`, time zone **UTC**. This runs at :05, :20, :35 and :50 past every hour, so it never collides with the 06:00 job.

### Job 2 · `fusion-roc-daily-close` (06:00 GMT)

| Task | Notebook | Parameters | Depends on |
|---|---|---|---|
| `silver_daily` | `02_silver_history` | `catalog`, `schema`, `mode = daily` | — |
| `gold_close` | `03_gold` | `catalog`, `schema`, `mode = close` | `silver_daily` |
| `correlation` | `05_correlation` | `catalog`, `schema` | `gold_close` |
| `outlook` | `06_outlook` · compute: **SQL warehouse** (Pro or Serverless) | none (settings are in the notebook) | `correlation` |

Schedule: cron `0 0 6 * * ?`, time zone **UTC**. The whole chain usually finishes well before the 08:30 facts job.

> For the `outlook` task, choose the SQL warehouse in the task's **Compute** field (notebook tasks that contain only SQL can run on a SQL warehouse).

### Job 3 · `fusion-roc-facts` (08:30 GMT)

| Task | Notebook | Parameters |
|---|---|---|
| `gold_facts` | `03_gold` | `catalog`, `schema`, `mode = facts` |

Schedule: cron `0 30 8 * * ?`, time zone **UTC**.

**Settings for all three jobs:**
- **Maximum concurrent runs = 1** (job settings), so a slow run is never overlapped by the next one.
- **Retries = 1** on each task, to absorb an occasional write conflict.
- **Notifications:** add the platform team's email **On failure**.
- **Run as:** a **service principal** in production (it needs the same permissions as you, including `SELECT` on the sources).

**You should see:** after the first scheduled refresh, the job run shows both tasks green, and `SELECT max(computed_at) FROM gold_defcon_live` shows a time from the last 15 minutes.

> Notebooks `00`, `01` and `04` are **not** scheduled. Run `01` when a rule changes and `04` when a metric definition changes.

---

## 8. Alert notifications (Databricks SQL Alerts)

Alerts are written to `gold_alert_event` by every Gold run. To send them to people:

1. Ask a workspace admin to create **notification destinations** under **Settings → Notifications**: one **Microsoft Teams** webhook and/or the email addresses for each audience.
2. In **SQL Editor**, create and save this query as `fusion_new_alerts`:
   ```sql
   SELECT level, rule_name, title, detail, first_seen_at
   FROM situational_awareness.situational_awareness_schema.gold_alert_event
   WHERE first_seen_at >= current_timestamp() - INTERVAL 15 MINUTES
   ORDER BY first_seen_at DESC
   ```
3. Click **Create → Alert** from the saved query. Condition: **row count > 0**. Schedule: **every 15 minutes**. Add the destinations.
4. Optional: create one alert per level (e.g. `WHERE level IN ('High','Critical')` to email leaders, all levels to Teams).

Rules in **test** mode write to `gold_alert_shadow` instead, so they never trigger these notifications.

---

## 9. Genie Agent and glossary

1. Follow **`07_genie_agent_setup.md`**: create the agent on the metric views, paste the instructions and example SQL queries, add the benchmark questions, run them (target 90%+), then share it with the pilot group so they can use it in **Genie One**.
2. Optional: if Unity Catalog **Pages** are enabled in your workspace, create the three glossary pages using the text in **`08_uc_pages.md`**.

---

## 10. Managing rules after go-live (no code changes)

All business rules live in tables managed by **`01_reference_tables`**:

| What you want to do | How |
|---|---|
| Switch an alert rule on, off, or into **test** (shadow) mode | Change its toggle, set **a · Save toggles = yes**, Run all, then set it back to **no** |
| Turn an exclusion on or off (e.g. an Insider noise pattern) | Same, with the **c · Exclude …** toggles |
| Include or leave out a domain from the overall Fusion DEFCON | Same, with the **d · Include … in Fusion DEFCON** toggles |
| Change a threshold, weight or report setting | One-line SQL `UPDATE`, examples at the end of notebook 01 |
| Add a new alert rule or exclusion | SQL `INSERT`, examples at the end of notebook 01; start new alert rules in `test` |
| Undo a change | `DESCRIBE HISTORY ref_alert_rules;` then `RESTORE TABLE ref_alert_rules TO VERSION AS OF <n>;` |

Changes take effect on the next scheduled run. If a rule's query fails, it is logged in `rule_run_log` and skipped; everything else carries on.

> Exclusion changes apply to incidents processed from then on. To apply a change to the whole history, run `02_silver_history` once with **Mode = backfill**.

---

## 11. Check it is working

Run these in the SQL editor (with your catalog and schema selected):

```sql
-- Current DEFCON per domain (today so far, GMT)
SELECT domain, MEASURE(current_defcon) AS defcon, MEASURE(current_band) AS band, MEASURE(current_reason) AS reason
FROM mv_defcon_live WHERE defcon_date = current_date() GROUP BY ALL;

-- Silver freshness (should be within the last 20 minutes once jobs run)
SELECT max(refreshed_at) FROM silver_unified_incident;

-- Alerts raised today
SELECT rule_id, level, title, first_seen_at FROM gold_alert_event WHERE date(first_seen_at) = current_date() ORDER BY first_seen_at DESC;

-- Any alert rule failing?
SELECT * FROM rule_run_log WHERE outcome = 'error' ORDER BY run_at DESC LIMIT 20;

-- Latest fact pack
SELECT report_date, as_of FROM gold_daily_facts ORDER BY report_date DESC LIMIT 1;

-- Correlation and outlook ran today?
SELECT max(computed_at) FROM gold_incident_clusters;
SELECT domain, outlook_band, worst_case_band, run_date FROM gold_outlook;
```

---

## 12. Troubleshooting

| Message or symptom | Cause | Fix |
|---|---|---|
| `TABLE_OR_VIEW_NOT_FOUND … silver_unified_incident` | Silver was never backfilled | Run `02_silver_history` with **Mode = backfill** (a refresh on an empty schema now switches to backfill automatically) |
| "Rule table … missing or out of date – run 01_reference_tables first" | Rule tables not created, or an older version | Run `01_reference_tables` |
| "Silver tables not found – run 02_silver_history (backfill) first" | Gold run before Silver | Run step 6.2, then 6.3 |
| No fact pack printed | `03_gold` was not run with **Mode = facts** | Set the mode to `facts` and click **Run all** |
| `METRIC_VIEW_INVALID_VIEW_DEFINITION` | Old runtime, or an edited YAML | Use Serverless or DBR 17.2+; re-import `04_semantic_layer` from the repo |
| `ai_forecast` … requires a SQL warehouse / function not found | `06_outlook` attached to a cluster | Attach a **Pro or Serverless SQL warehouse** (notebook and job task) |
| `ai_forecast` version 2 not enabled | Preview not turned on | Admin enables it under **Previews**, or change `version => '2'` to `'1'` in the `ai_forecast` call |
| `UNBOUND_SQL_PARAMETER` or `INVALID_PARAMETER_VALUE.AI_FORECAST_VERSION` in `06_outlook` | An older copy of the notebook | Re-import `06_outlook.sql` from the repo |
| 04 says a correlation / outlook view was "skipped" | 05 or 06 has not run yet | Run 05 and 06, then re-run 04 |
| Imported `.py` file opens as plain text | Imported with the wrong option | Delete it and import again with **Import → File** (step 4, Option B) |
| Widget change "did nothing" | Changing a widget does not re-run cells | Click **Run all** after changing a widget |
| `PERMISSION_DENIED` on a source view | Missing `SELECT` on the real table | Ask the data owner to grant it (to you and the job's service principal) |
| Job task fails occasionally with a concurrent write error | Two runs touched the same table | Keep **Maximum concurrent runs = 1** and **Retries = 1**; keep the refresh cron at `0 5/15 * * * ?` |
| DEFCON looks wrong at the start of the day | "Today" is a so-far score and rises during the day | Expected. Final daily scores are fixed at the 06:00 GMT close |
| Toggles in 01 don't match the tables | Someone edited the tables directly | Set **a · Refresh toggles = yes**, Run all, set it back to **no**, Run all |

---

## 13. Time zone

Everything runs on **GMT**. Every notebook sets `SET TIME ZONE 'GMT'`, and the job schedules above use UTC (the same clock as GMT). "Today" means GMT today so far; "yesterday" means 00:00–23:59 GMT.

---

## 14. What is not in this release

- The **live dashboard** (AI/BI) and the **9 AM briefing job** (AI writing, fact check, email/Teams delivery) are the next build steps. All their data is ready: `mv_*` metric views for the dashboard and `gold_daily_facts` for the briefing.
- The **DEFCON scoring bands inside each domain** are still part of the DEFCON SQL; all other rules are in tables.
- **Correlation, phases 2 and 3:** leading-indicator alert rules and an "Outlook" section in the 9 AM briefing (phase 2), and an escalation-risk model (phase 3, needs 12+ months of history and privacy sign-off for people-level features). Phase 1 (links, clusters, signal correlation, forecast bands and outlook) is included.

---

## 15. Start again (test workspaces only)

To reset everything in a test schema:

```sql
DROP SCHEMA situational_awareness.situational_awareness_schema CASCADE;
CREATE SCHEMA situational_awareness.situational_awareness_schema;
```

Then repeat from step 5. To restore only the rules to their defaults, run `01_reference_tables` with **a · RESET all rules to defaults = yes**.
