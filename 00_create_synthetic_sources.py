# Databricks notebook source
# MAGIC %md
# MAGIC # Fusion ROC · Synthetic source tables
# MAGIC
# MAGIC Creates the **13 source tables** (12 + the raw Proofpoint feed) used by the Fusion ROC solution in your own catalog and schema, and fills them with synthetic data that exercises every rule in the customer's queries (unified incident v4, DEFCON v4, Proofpoint, watchTowr).
# MAGIC
# MAGIC * Table names match the source table names; schemas match `Source_Schema.xlsx` (Proofpoint uses the columns of the Proofpoint query).
# MAGIC * All timestamps are generated **relative to now**, so the 24-hour windows always contain data. Re-run to refresh, or use the *trickle* cell to simulate live arrivals.
# MAGIC * No real people, customers, vendors or CVEs: names, hosts (`*.example-bank.test`), IPs (203.0.113.0/24) and CVE numbers are synthetic.
# MAGIC
# MAGIC **Built-in test scenarios** (`d` = days ago)
# MAGIC
# MAGIC | ID | What it tests | Where |
# MAGIC |---|---|---|
# MAGIC | S1 | Late-logged High-GRAM Insider case (event 2 days ago, logged today) | rpt_intr_incidents |
# MAGIC | S2 | DBR case closed in last 24h with **no** completed CFCC task (must be kept) | snow_dbr_tasks |
# MAGIC | S3 | DBR case with 3 business-impacted rows (must not duplicate) | dbr_business_impacted_view |
# MAGIC | S4 | DBR case missing from pc_scb_mdbn_work (kept from v4, rating NULL) | pc_scb_mdbn_work |
# MAGIC | S5 | CTPS d3: 3 High, 0 Medium (pending severity-ladder question) | rpt_ctpi_incidents |
# MAGIC | S6 | CTPS volume exactly 10 (d5) and 15 (d6) — band edges | rpt_ctpi_incidents |
# MAGIC | S7 | CDC true positives exactly 20 (d4) | snow_latest_incident |
# MAGIC | S8 | Insider case closed in last 24h with close notes (column alignment) | rpt_intr_incidents |
# MAGIC | S9 | 'Fusion' (capital F) noise row - excluded from v4 | rpt_intr_incidents |
# MAGIC | S10 | Insider case opened then cancelled (needs reconciliation) | rpt_intr_incidents |
# MAGIC | S12 | watchTowr hunt flips to Impacted in latest snapshot | watchtowr_hunts |
# MAGIC | S13 | Proofpoint High spike in the last hour | proofpoint_dlp |
# MAGIC | S14 | DLP day d1 with 2 Medium + 3 High grades (High must win: score 50) | rpt_dlp_actions |
# MAGIC | S15 | DLP escalations: d6 = 24 counted; Korea group and 4 policies excluded; blanks kept | rpt_dlp_actions / incidents |
# MAGIC | S16 | Raw Proofpoint volume bands: d3 17.5k, d7 22k, d11 27.5k, d15 31.5k | proofpoint_dlp_raw |
# MAGIC | S18 | A DLP case referenced by an Insider case and an open DBR case (3-domain cluster in 05_correlation) | rpt_dlp_actions / rpt_intr_incidents / parsed_view |
# MAGIC | S17 | DLP Very High grade on d8 - counted with High from v4 (score 45) | rpt_dlp_actions |
# MAGIC | — | DBR0016338 present as a normal case (exclusion removed) | snow_latest_record_parsed_view |
# MAGIC
# MAGIC Elevated DEFCON days are also planted (e.g. CDC High today, DBR slow response on d2, Insider High on d3).

# COMMAND ----------

dbutils.widgets.text("catalog", "situational_awareness", "Catalog")
dbutils.widgets.text("schema", "situational_awareness_schema", "Schema")
dbutils.widgets.text("history_days", "95", "History days")   # 3-month backfill + margin
dbutils.widgets.text("seed", "42", "Random seed")

CATALOG = dbutils.widgets.get("catalog")
SCHEMA  = dbutils.widgets.get("schema")
DAYS    = int(dbutils.widgets.get("history_days"))
SEED    = int(dbutils.widgets.get("seed"))

spark.sql(f"USE CATALOG `{CATALOG}`")
spark.sql(f"USE SCHEMA `{SCHEMA}`")
spark.sql("SET TIME ZONE 'GMT'")   # all days are GMT (agreed with Fusion)

import random, json
from datetime import datetime, timedelta
NOW = spark.sql("SELECT current_timestamp() AS now").collect()[0]["now"].replace(tzinfo=None, microsecond=0)
print(f"Writing to {CATALOG}.{SCHEMA} | now = {NOW} | {DAYS} days of history | seed {SEED}")

# COMMAND ----------

# Column definitions taken from Source_Schema.xlsx (proofpoint_dlp follows the Proofpoint query)
DDL = {
  "snow_latest_incident": """
  `number` string,
  `sys_tags` string,
  `duplicate_count` bigint,
  `ingestion_date` date,
  `user_u_cmn_location` string,
  `user_first_name` string,
  `user_last_name` string,
  `user_location` string,
  `user_vip` boolean,
  `user_user_name` string,
  `user_department` string,
  `user_country` string,
  `user_city` string,
  `impacted_country_name` string,
  `priority` string,
  `category` string,
  `assigned_to` string,
  `u_detective_controls` string,
  `u_third_party_name` string,
  `u_sampled_for_qa` string,
  `u_analyst_feedback` string,
  `close_code` string,
  `u_closure_shift` string,
  `u_analyst_summary` string,
  `u_actor_characterization` string,
  `u_departments` string,
  `u_cdc_impact` string,
  `u_location_of_observed_malicious_activity` string,
  `closed_by` string,
  `u_forensic_assign_time_utc` string,
  `u_event_severity` string,
  `u_incident_analysis_outcome` string,
  `u_standardized_work_notes` string,
  `u_forensic_approved_time_utc` string,
  `subcategory` string,
  `u_status_reason` string,
  `description` string,
  `u_finetuning_required` string,
  `u_source_of_infection` string,
  `security_tags` string,
  `assignment_group` string,
  `u_shift` string,
  `u_forensic_service_category` string,
  `referrer_url` string,
  `u_shift_handover` string,
  `u_impacted_country` string,
  `u_quality_of_analysis` string,
  `u_master_ticket` string,
  `u_host_name` string,
  `u_personal_data_involved` string,
  `u_mod_comments` string,
  `u_forensic_case_id` string,
  `business_criticality` string,
  `pir_respondents` string,
  `u_fp_subcategory` string,
  `short_description` string,
  `u_escalate_to_tier2` boolean,
  `contact_type` string,
  `u_kronos_event` string,
  `u_vip_user_involved` boolean,
  `risk_score` string,
  `state` string,
  `u_tenant` string,
  `u_reported_by` string,
  `u_preventive_controls` string,
  `u_initial_response_time` timestamp,
  `u_containment_time` timestamp,
  `u_event_generation_time` timestamp,
  `closed_at` timestamp,
  `sys_created_on` timestamp,
  `sys_updated_on` timestamp,
  `u_incident_resolution_time` string,
  `u_time_escalated_to_mim_utc` string,
  `u_forensic_close_time_utc` string,
  `original_value` string
""",
  "snow_latest_record_parsed_view": """
  `INCIDENTID` string,
  `u_reporter_email` string,
  `u_bankid_and_name_if_yes` string,
  `u_staff_title` string,
  `u_exact_entities` string,
  `u_causer_of_the_inc_a_member` string,
  `u_basic_personal_data` array<string>,
  `u_cdc_ticket_no_after_advising` string,
  `u_staff_name` string,
  `u_other_rec_type` string,
  `u_business_partner_details` array<string>,
  `u_record_format_involved_in_incident` array<string>,
  `u_staff_email` string,
  `u_bankid_brm` string,
  `u_estimate_entites` string,
  `u_action_taken` array<string>,
  `u_other_6` string,
  `u_economical_financial_data` array<string>,
  `u_staff_country` string,
  `u_off_identifiers` array<string>,
  `u_allow_staff_notification_emails` string,
  `u_other_4` string,
  `u_brm_bank_id` string,
  `u_lm_name` string,
  `u_rb_retail_banking_sbf` array<string>,
  `u_gsf_sbf` array<string>,
  `u_lm_email` string,
  `u_best_describes_individual_impacted_by_inc` array<string>,
  `u_type_of_suspected_dbr_reporting` array<string>,
  `u_data_breach_occur_event_type` string,
  `u_action_taken_since_discovered` string,
  `u_other_8` string,
  `u_confidential_info` array<string>,
  `u_reporting_on_behalf` string,
  `u_reporter_city` string,
  `u_emp_records` array<string>,
  `u_details_of_reporter` string,
  `u_human_error` array<string>,
  `u_reasons_for_delay` string,
  `u_staff_city` string,
  `u_type_of_corporate_info_impacted` array<string>,
  `u_insert_dlp_number` string,
  `u_record_estimate` string,
  `u_reporter_department` string,
  `u_incident_detailed_information` string,
  `u_cpvb_pvb_sbf` array<string>,
  `u_reporter_group_entity` string,
  `u_incident_first_discovered` timestamp,
  `u_lm_department` string,
  `work_end` string,
  `state` string,
  `u_consumer_pvt_sbf` array<string>,
  `u_staff_department` string,
  `u_other_5` string,
  `u_lm_city` string,
  `u_who_what_caused_databreach` array<string>,
  `u_write_in_detail` string,
  `u_information_refer_to_minor` string,
  `u_other_ext_stakeholders_details` string,
  `u_type_of_personal_information_impacted` array<string>,
  `work_start` string,
  `active` string,
  `u_how_many_entities_impacted` string,
  `u_reporter_country` string,
  `u_loss_disposal_info` array<string>,
  `u_other_2` string,
  `assignment_group` string,
  `u_when_incident_occur` timestamp,
  `u_corporate_items_sbf` array<string>,
  `u_view_as_intial_business_impact_risk_assesment` string,
  `u_informed_impacted_individual` array<string>,
  `u_other_action_taken` string,
  `u_tech_innovation_sbf` array<string>,
  `u_fit_reporting_dbr_criteria` string,
  `u_has_scb_advised_incident` string,
  `u_vendor_details` string,
  `u_bankid_cfcc` string,
  `u_unauth_disclosure_info` array<string>,
  `u_exact_records` string,
  `u_bankid_and_name_if_yes_user_name` string,
  `u_main_trigger_of_incident` array<string>,
  `sys_created_on` timestamp,
  `u_lm_title` string,
  `u_insert_authority_who_reported` string,
  `u_ccid_corp_sbf` array<string>,
  `u_exact_number` string,
  `assigned_to` string,
  `u_who_has_info_been_disclosed` array<string>,
  `x_scb_sc_purchase_breached` string,
  `u_staff_group_entity` string,
  `u_gbs_sbf` array<string>,
  `u_dbrt_assign_datetime` timestamp,
  `u_other_7` string,
  `u_process_failure` array<string>,
  `u_country_impacted_domiciled` array<string>,
  `u_type_of_scb_non_public_info_impacted` array<string>,
  `u_incsubmitteddatetime` timestamp,
  `u_what_business_impacted` array<string>,
  `u_operations_sbf` array<string>,
  `u_enter_estimate` string,
  `u_initial_email_sent_dt` string,
  `u_external_org_types` array<string>,
  `short_description` string,
  `u_other_3` string,
  `u_potential_type_harm` string,
  `description` string,
  `u_reporter_phone_no` string,
  `sys_updated_on` timestamp,
  `closed_at` timestamp,
  `u_other_1` string,
  `category` string,
  `opened_at` timestamp,
  `urgency` string,
  `u_bankid_add_stakeholder` array<string>,
  `u_sensitive_personal` array<string>,
  `u_reporter_name` string,
  `u_tech_app_affected` string,
  `u_involved_staff` string,
  `u_are_you_reporting` string,
  `u_staff_misconduct` array<string>,
  `u_how_db_incident_discovered` array<string>,
  `u_how_many_records_involved` string,
  `u_client_group` array<string>,
  `number` string,
  `u_sc_ventures_sbf` array<string>,
  `u_lm_phone_no` string,
  `u_business_support_sbf` array<string>,
  `u_all_country_impacted_by_incident` array<string>,
  `u_reporter_title` string,
  `u_details_of_lm` string,
  `u_do_not_now_will_take_immediate_action` string,
  `u_staff_phone_no` string,
  `u_enter_oneit_remedy_number` string,
  `u_data_breached_country` array<string>,
  `u_employee_group` array<string>,
  `closed_at_formatted` string
""",
  "dbr_business_impacted_view": """
  `INCIDENTID` string,
  `closed_at` timestamp,
  `state` string,
  `u_what_business_impacted` string,
  `merged_sbf` string,
  `count` bigint
""",
  "pc_scb_mdbn_work": """
  `PXAPPLICATION` string,
  `PXAPPLICATIONVERSION` string,
  `PXCOMMITDATETIME` timestamp,
  `PXCOVEREDCOUNT` bigint,
  `PXCOVEREDCOUNTOPEN` bigint,
  `PXCOVEREDCOUNTUNSATISFIED` bigint,
  `PXCOVERINSKEY` string,
  `PXCREATEDATETIME` timestamp,
  `PXCREATEOPERATOR` string,
  `PXCREATEOPNAME` string,
  `PXCREATESYSTEMID` string,
  `PXCURRENTSTAGE` string,
  `PXCURRENTSTAGELABEL` string,
  `PXEXTERNALSYSTEMUPDATECOUNT` bigint,
  `PXINSNAME` string,
  `PXOBJCLASS` string,
  `PXSAVEDATETIME` timestamp,
  `PXUPDATEDATETIME` timestamp,
  `PXUPDATEOPERATOR` string,
  `PXUPDATEOPNAME` string,
  `PXUPDATESYSTEMID` string,
  `PXURGENCYWORK` bigint,
  `PYACKTIMESTAMP` timestamp,
  `PYAGEFROMDATE` string,
  `PYCHARGEAMOUNT` bigint,
  `PYCHARGETO` string,
  `PYCONTACTCHANNEL` string,
  `PYCONTACTTYPE` string,
  `PYCUSLEVEL` string,
  `PYCUSTOMER` string,
  `PYCUSTOMERENTERPRISE` string,
  `PYCUSTOMERNAME` string,
  `PYCUSTOMERORG` string,
  `PYCUSTOMERSATISFIEDTIMESTAMP` timestamp,
  `PYDESCRIPTION` string,
  `PYEFFORTACTUAL` string,
  `PYEFFORTESTIMATE` string,
  `PYEFFORTESTIMATETIMESTAMP` timestamp,
  `PYELAPSEDCUSTOMERACK` string,
  `PYELAPSEDCUSTOMERUNSATISFIED` bigint,
  `PYELAPSEDPASTDEADLINE` string,
  `PYELAPSEDPASTGOAL` string,
  `PYELAPSEDSTATUSNEW` bigint,
  `PYELAPSEDSTATUSOPEN` bigint,
  `PYELAPSEDSTATUSPENDING` bigint,
  `PYEVENTID` string,
  `PYFOLDERTYPE` string,
  `PYID` string,
  `PYLABEL` string,
  `PYORIGDIVISION` string,
  `PYORIGORG` string,
  `PYORIGORGUNIT` string,
  `PYORIGUSERDIVISION` string,
  `PYORIGUSERID` string,
  `PYORIGUSERWORKGROUP` string,
  `PYOWNERDIVISION` string,
  `PYOWNERORG` string,
  `PYOWNERORGUNIT` string,
  `PYPRIMARYCONTACT` string,
  `PYPROBLEMREASON` string,
  `PYPROBLEMSOURCE` string,
  `PYPROBLEMTYPE` string,
  `PYREOPENCOUNT` bigint,
  `PYREOPENTIMESTAMP` timestamp,
  `PYRESOLUTIONCOMPLEXITY` string,
  `PYRESOLUTIONCOST` string,
  `PYRESOLVEDDIVISION` string,
  `PYRESOLVEDORG` string,
  `PYRESOLVEDORGUNIT` string,
  `PYRESOLVEDTIME` string,
  `PYRESOLVEDTIMESTAMP` timestamp,
  `PYRESOLVEDUSERID` string,
  `PYRESOLVEDUSERWORKGROUP` string,
  `PYROOTCAUSE` string,
  `PYSLADEADLINE` string,
  `PYSLAGOAL` string,
  `PYSLANAME` string,
  `PYSTATUSCUSTOMERSAT` string,
  `PYSTATUSWORK` string,
  `PYWORKLISTDATE1` string,
  `PYWORKLISTDATETIME1` timestamp,
  `PYWORKLISTDATETIME2` timestamp,
  `PYWORKLISTDECIMAL1` string,
  `PYWORKLISTDECIMAL2` string,
  `PYWORKLISTINTEGER1` string,
  `PYWORKLISTTEXT1` string,
  `PYWORKLISTTEXT2` string,
  `PYWORKLISTTEXT3` string,
  `PZINSKEY` string,
  `PZPVSTREAM` string,
  `EMPLOYEENAME` string,
  `DEPARTMENTNAME` string,
  `INCIDENTTYPE` string,
  `ENTITYIMPACT` string,
  `SIGNIFICANT` string,
  `COUNTRY` string,
  `COUNTRYCODE` string,
  `BUSINESSFUNCTION` string,
  `REGIONCODE` string,
  `LINEMANAGERPSID` string,
  `TYPEOFDATA` string,
  `DATALOSSCLASSIFICATION` string,
  `WHOAREOTHERINVOLVED` string,
  `IMPACTDATATYPE` string,
  `IMPACTEDBUSINESS` string,
  `CANCELREASON` string,
  `INVOLVEDSTAFFID` string,
  `INVOLVEDSTAFFNAME` string,
  `BIRAMODE` string,
  `INCSUBMITTEDDATETIME` timestamp,
  `ORREVIEWER` string,
  `LCREVIEWER` string,
  `OTHREVIEWER` string,
  `LMREVIEWER` string,
  `IMPACTEDCOUNTRY` string,
  `INCOCCURDATETIME` timestamp,
  `INCDISCOVERYDATETIME` timestamp,
  `REFERREDBY` string,
  `REFERENCEID` string,
  `REMEDIALACTIONS` string,
  `REPORTABILITY` string,
  `DBRTREVIEWER` string,
  `INCRESUMBITDATETIME` timestamp,
  `BRMSTATUS` string,
  `BRMSUBDATETIME` timestamp,
  `LOCSTATUS` string,
  `LOCSUBDATETIME` timestamp,
  `DBTSTATUS` string,
  `DBTSUBDATETIME` timestamp,
  `LMSTATUS` string,
  `LMSUBDATETIME` timestamp,
  `OTHSTATUS` string,
  `OTHSUBDATETIME` timestamp,
  `EORPREFERENCEID` string,
  `EORPREPORTABILITY` string,
  `BIZRISKRATING` string,
  `CCBREACH` string,
  `PRIVACYBREACH` string,
  `OCCURRENCECOUNTRY` string,
  `LMINTSAVEDATETIME` timestamp,
  `DBTINTSAVEDATETIME` timestamp,
  `BRMINTSAVEDATETIME` timestamp,
  `LOCINTSAVEDATETIME` timestamp,
  `PRIVACYBREACHREGULATORDATE` timestamp,
  `BANKINGSECRECYREGULATORDATE` timestamp,
  `HARMLIKELIHOOD` string,
  `HARMTYPE` string,
  `IMPACTEDREGIONS` string,
  `BRMID` string,
  `CFCCID` string,
  `DBRTASSIGNDATETIME` timestamp,
  `INCIDENTCLOSUREDATE` timestamp,
  `NUMBEROFDAYSOPEN` string,
  `CFCCCORPDATAONLY` string,
  `RELATED_TO` string,
  `REPORTING_ON_BEHALF` string
""",
  "snow_dbr_tasks": """
  `INCIDENTID` string,
  `number` string,
  `TASKID` string,
  `u_review_task_type` string,
  `u_initial_assessment_submitted_date` timestamp,
  `u_final_assessment_submitted_date` timestamp,
  `u_other_comments` string,
  `comments_and_work_notes` string,
  `acknowledged_on` timestamp,
  `u_add_notes` string,
  `description` string,
  `u_name_privacy` string,
  `u_type_of_notification_privacy` string,
  `u_justification` string,
  `activity_due` string,
  `u_method_privacy` string,
  `x_scb_sc_purchase_breacsnohed` string,
  `group_list` string,
  `u_method_notification` string,
  `sys_updated_on` timestamp,
  `state` string,
  `active` string,
  `u_lm_incident_actions` string,
  `sys_updated_by` string,
  `u_regulatory_body` string,
  `sys_created_by` string,
  `location` string,
  `u_assessment_not_made_within_72hours` string,
  `u_law_regulation_banking_secrecy` string,
  `u_sufficient_info_cfcc` string,
  `knowledge` string,
  `comments` string,
  `u_lm_incident` string,
  `u_other_privacy` string,
  `u_cfcc_bank_id` string,
  `substate` string,
  `u_brm` string,
  `u_brm2` string,
  `u_brm3` string,
  `u_brm4` string,
  `u_brm_5` string,
  `u_reference_number` string,
  `u_have_brm_cfcc_final_review_submitted` string,
  `opened_at` string,
  `u_other_banking_secrecy` string,
  `closed_by` string,
  `u_lm_satisfy_databreach` string,
  `closed_at` string,
  `u_type_notification_banking` string,
  `opened_by` string,
  `u_malicious_criminal_attack` string,
  `u_security_incident_breach` string,
  `u_glide_list_3` string,
  `u_regulations` string,
  `u_dbr_closure_checklist` string,
  `assigned_to` string,
  `u_other` string,
  `x_scb_sc_purchase_po_number` string,
  `calendar_duration` string,
  `u_reporter_country_cfcc` string,
  `u_choice_1` string,
  `order` string,
  `u_assessment_privacy` string,
  `u_mandatory_privacy` string,
  `u_regulation` string,
  `work_end` string,
  `u_lm_satisfy_incident` string,
  `x_scb_sc_purchase_open_closed` string,
  `assigned_vendor` string,
  `u_specify_assessment` string,
  `short_description` string,
  `actual_travel_duration` string,
  `u_other_review_comments` string,
  `u_assessment` string,
  `u_human_error` string,
  `cmdb_ci_business_app` string,
  `impact` string,
  `u_please_specify_the_mandatory_notification` string,
  `made_sla` string,
  `u_proposed_date_and_time_of_banking_secrecy` timestamp,
  `u_sys_error_malfuction` string,
  `u_proposed_date_and_time_of_banking` timestamp,
  `assignment_group` string,
  `work_start` string,
  `u_assessment_breach_crop` string,
  `u_incident_regulatory_impact_for_ciso` string,
  `u_sufficient_info_ciso` string,
  `value` string
""",
  "rpt_intr_incidents": """
  `id` string,
  `short_description` string,
  `state` string,
  `incident_analysis_outcome` string,
  `severity` string,
  `assigned_to` string,
  `event_generation_time` timestamp,
  `impacted_country` string,
  `created_on` timestamp,
  `opened_at` timestamp,
  `substate` string,
  `potential_risk_indicators` string,
  `request_category` string,
  `subcategory` string,
  `contact_type` string,
  `personal_data_involved` string,
  `parent_security_incident` string,
  `priority` string,
  `secure_notes` string,
  `master_ticket` string,
  `category` string,
  `time_escalated_to_mim_utc` string,
  `watchlists` string,
  `business_criticality` string,
  `assignment_group` string,
  `duplicated_ticket` string,
  `work_notes` string,
  `closed_at` timestamp,
  `sys_updated_on` timestamp,
  `affected_user_first_name` string,
  `affected_user_last_name` string,
  `affected_user_user_name` string,
  `affected_user_country` string,
  `affected_user_vip` string,
  `ingestion_date` date,
  `original_value` string
""",
  "rpt_ctpi_incidents": """
  `id` string,
  `short_description` string,
  `state` string,
  `assigned_to` string,
  `assignment_group` string,
  `created_on` timestamp,
  `third_party_identified` string,
  `early_breach_notification` string,
  `first_detected_by_ctpi` string,
  `was_intelligence_available_to_enable_detection` string,
  `select_scb_third_party_vendor` string,
  `impacted_country` string,
  `ctpi_threat_bulletin_id` string,
  `event_generation_time` string,
  `service_availability_impacted` string,
  `major_incident` string,
  `network_system_connectivity_impacted` string,
  `initial_response_time` timestamp,
  `scb_impact` string,
  `client_tier` string,
  `event_severity` string,
  `work_notes` string,
  `category` string,
  `select_scb_third_party_vendor_renamed` string,
  `how_intelligence_was_ingested` string,
  `third_party_engagement_led_to_additional_intelligence_discovery` string,
  `closed_at` string,
  `third_party_industry` string,
  `sys_updated_on` timestamp,
  `subcategory` string,
  `scb_data_impacted` string,
  `incident_analysis_outcome` string,
  `affected_user_country` string,
  `affected_user_user_name` string,
  `affected_user_last_name` string,
  `affected_user_vip` string,
  `affected_user_first_name` string,
  `relationship_manager_user_name` string,
  `ingestion_date` date,
  `original_value` string
""",
  "rpt_dlp_actions": """
  `id` string,
  `ingestion_date` date,
  `case_id` string,
  `data_breach_incident` string,
  `reason` string,
  `incident_trigger` string,
  `priority` string,
  `event_id` string,
  `status` string,
  `location` string,
  `progress` string,
  `resolution` string,
  `date_assigned_to_dbr_team` timestamp,
  `date_escalated` timestamp,
  `created_at` timestamp,
  `updated_at` timestamp,
  `investigation_outcome_recommendation` string,
  `mt_member` string,
  `business_division_desc` string,
  `state` string,
  `business_section_desc` string,
  `grade_or_rating` string,
  `mt1_name` string,
  `business_unit_desc` string,
  `global_business_function_desc` string,
  `business_function_desc` string,
  `responded_date` timestamp,
  `closed_at` timestamp,
  `original_value` string
""",
  "rpt_dlp_incidents": """
  `id` string,
  `ingestion_date` date,
  `sender` string,
  `recipient_destination_url` string,
  `subject` string,
  `destination` string,
  `assignment_group` string,
  `source_file` string,
  `destination_path` string,
  `source` string,
  `severity` string,
  `has_attachment` string,
  `correlation_id` string,
  `source_file_path` string,
  `matches` string,
  `assigned_to` string,
  `last_actioned_by` string,
  `type` string,
  `uid` string,
  `caller` string,
  `application_name` string,
  `policy` string,
  `kronos_event` string,
  `dismissal_reason` string,
  `prevention_status` string,
  `machine` string,
  `comment` string,
  `parent` string,
  `generic_id` string,
  `updated_at` timestamp,
  `occurred_on` timestamp,
  `created_at` timestamp,
  `closed_at` timestamp,
  `sent_on` timestamp,
  `location_country` string,
  `department` string,
  `first_name` string,
  `user_name` string,
  `lm_first_name` string,
  `lm_last_name` string,
  `lm_user_name` string,
  `original_value` string
""",
  "watchtowr_findings": """
  `id` bigint,
  `title` string,
  `created_at` timestamp,
  `cvssv3_score` double,
  `cvssv3_metrics` string,
  `state` string,
  `description` string,
  `impact` string,
  `finding_impact` string,
  `tags` array<struct<id:bigint,name:string>>,
  `evidence` string,
  `recommendation` string,
  `references` string,
  `severity` string,
  `status` string,
  `affected` struct<data:struct<type:string,id:string,status:string,created_at:string,metadata:map<string,string>,businessUnits:array<struct<id:int,name:string>>,ip:string,ip_id:int,port:int,banner:string,service:string,state:string,last_seen_at:string,name:string,source:string,discovery_reason:string,criticality:string,customProperties:array<string>,engineSettings:map<string,string>,platform:string,url:string,owner:string,provider:string>>,
  `affected_orig_json` string,
  `cve_id` string,
  `epss_score` double,
  `last_seen` timestamp,
  `retest` struct<retest_remaining:bigint,current_retest:struct<status_occurred_at:string,requested_by:string,requested_at:string,retest_status:string,completed_at:string,evidence:string>>,
  `retest_history` array<struct<status_occurred_at:string,requested_by:string,requested_at:string,retest_status:string,completed_at:string,evidence:string>>,
  `assigned_user` struct<name:string>,
  `last_status_updated_at` timestamp,
  `age` bigint,
  `criticality` string,
  `customProperties` array<struct<id:bigint,key:string,value:string,isPreset:boolean>>,
  `detection_rules` array<string>,
  `finding_retests` struct<requested_by:string,requested_at:string,retest_status:string,status_occurred_at:string,completed_at:string,evidence:string>,
  `ingestion_date` date,
  `ingestion_timestamp` timestamp,
  `query_update_to_timestamp` timestamp
""",
  "watchtowr_hunts": """
  `id` bigint,
  `type` string,
  `created_at` timestamp,
  `updated_at` timestamp,
  `hunt_request_type` string,
  `title` string,
  `total_findings` int,
  `total_assets` int,
  `status` string,
  `rapid_exposure_mechanism` string,
  `ingestion_date` date,
  `ingestion_timestamp` timestamp
""",
  "proofpoint_dlp_raw": """
  `eh_timestamp` timestamp,
  `ingestion_date` date,
  `ingestion_timestamp` timestamp,
  `value` string,
  `kafka_metadata` string
""",
  "proofpoint_dlp": """
  `eh_timestamp` timestamp,
  `ingestion_date` date,
  `ingestion_timestamp` timestamp,
  `Incident_date_time` string,
  `incident_id` string,
  `Severity` string,
  `Quarantine_Folder` string,
  `value` string
""",
}

SOURCE_NAME = {
    "snow_latest_incident": "data_prod_ea.soar.snow_latest_incident",
    "snow_latest_record_parsed_view": "data_prod_ea.snow.snow_latest_record_parsed_view",
    "dbr_business_impacted_view": "teams_prod_ea.fusion.dbr_business_impacted_view",
    "pc_scb_mdbn_work": "data_prod_ea.snow.pc_scb_mdbn_work",
    "snow_dbr_tasks": "data_prod_ea.snow.snow_dbr_tasks",
    "rpt_intr_incidents": "data_prod_ea.soar.rpt_intr_incidents",
    "rpt_ctpi_incidents": "data_prod_ea.soar.rpt_ctpi_incidents",
    "rpt_dlp_actions": "data_prod_ea.soar.rpt_dlp_actions",
    "rpt_dlp_incidents": "data_prod_ea.soar.rpt_dlp_incidents",
    "watchtowr_findings": "data_cyber_prod_ea.easm.watchtowr_findings",
    "watchtowr_hunts": "data_cyber_prod_ea.easm.watchtowr_hunts",
    "proofpoint_dlp": "data_prod_ea.cyber.proofpoint_dlp",
    "proofpoint_dlp_raw": "data_cyber_prod_ea.proofpoint.proofpoint_dlp",
}

# COMMAND ----------

# Create (or re-create) the 12 empty tables
for t, cols in DDL.items():
    spark.sql(f"""
        CREATE OR REPLACE TABLE `{CATALOG}`.`{SCHEMA}`.`{t}` (
          {cols}
        ) USING DELTA
        COMMENT 'SYNTHETIC test copy of {SOURCE_NAME[t]} - no real data'
    """)
    print(f"created {t:34s} {len(spark.table(t).columns):4d} columns")

# COMMAND ----------

# Synthetic data generators (pure Python; scenario plans are the *_PLAN dicts)
R = random.Random(SEED)

# ---------------------------------------------------------------- helpers
def day_start(d):
    return (NOW - timedelta(days=d)).replace(hour=0, minute=0, second=0, microsecond=0)

def day_end(d):
    return NOW if d == 0 else day_start(d) + timedelta(days=1)

def rand_in_day(d, hours_back_max=None):
    start, end = day_start(d), day_end(d)
    if hours_back_max is not None:
        start = max(start, end - timedelta(hours=hours_back_max))
    return start + timedelta(seconds=R.uniform(0, max(1.0, (end - start).total_seconds() - 1)))

def day_fraction(d):
    return 1.0 if d > 0 else max(0.05, (NOW - day_start(0)).total_seconds() / 86400)

def fmt(ts):
    return None if ts is None else ts.strftime("%Y-%m-%d %H:%M:%S")

def cap(ts):
    """Return ts if it is in the past, else None (event has not happened yet)."""
    return ts if ts is not None and ts <= NOW else None

def pick(options, weights=None):
    return R.choices(options, weights=weights, k=1)[0]

COUNTRIES = ["SG", "IN", "HK", "GB", "AE", "MY", "CN", "KE", "PK", "BD", "US", "AE"]
CW        = [ 18,   20,   12,   10,    6,    6,    6,    4,    4,    4,    5,    5]
BUSINESS_UNITS = ["CIB", "WRB", "Group Functions", "Technology & Operations"]
VENDORS = ["Northwind Payments", "Contoso Cloud", "Fabrikam Logistics",
           "Tailspin Data", "Litware Print", "Adatum Analytics"]

# ================================================================ CDC
CDC_CATS = ["Social", "Malware", "Hacking", "Misuse", "Error"]
CDC_SEV  = {"SAR": "1. S@R", "Critical": "2. Critical", "High": "3. High",
            "Medium": "4. Medium", "Low": "5. Low"}
CDC_DESC = {"Social": "Phishing email reported by user",
            "Malware": "Malware detected on endpoint",
            "Hacking": "Suspicious login from unusual location",
            "Misuse": "Unauthorised use of privileged account",
            "Error": "Misconfigured access rule exposed service"}

# Scenario plans per day offset (0 = today). Anything not listed uses defaults.
CDC_VOLUME_PLAN = {2: 650, 7: 700, 10: 560}            # in-scope daily volume
CDC_TP_PLAN     = {4: 20, 2: 22, 7: 24, 13: 21, 16: 23} # true positives per day
CDC_SEV_PLAN    = {0: {"High": 1}, 1: {"Medium": 2}, 3: {"High": 1},
                   6: {"SAR": 3}, 9: {"Critical": 1}, 15: {"High": 2}}

_cdc_n = [0]
def cdc_row(ev, tp, sev, in_scope=True, tenant="CDC", cancelled=False, d=None):
    _cdc_n[0] += 1
    cat = pick(CDC_CATS) if in_scope else pick(["Policy Violation", "Other", "Information"])
    age_days = (NOW - ev).total_seconds() / 86400
    if cancelled:
        state = "Cancelled"
    elif age_days >= 3:
        state = pick(["Closed", "Review"], [85, 15]) if tp else "Closed"
    else:
        state = pick(["New", "In Progress", "Review", "Closed"], [25, 35, 15, 25])
    resolved = cap(ev + timedelta(hours=R.uniform(2, 48))) if state in ("Closed", "Review") else None
    if state in ("Closed", "Review") and resolved is None:
        state = "In Progress"
    outcome = "True Positive" if tp else pick(["False Positive", "Benign True Positive", "Inconclusive"], [70, 20, 10])
    sec_tags = "Escalated to CISO,MIM" if (tp and sev in ("Critical", "High") and R.random() < 0.6) else pick(["SOC", "Phishing", "EDR", ""])
    created = min(NOW, ev + timedelta(minutes=R.uniform(1, 20)))
    return {
        "number": f"SIR{1000000 + _cdc_n[0]:07d}",
        "u_tenant": tenant,
        "u_event_generation_time": ev,
        "sys_created_on": created,
        "sys_updated_on": resolved or min(NOW, created + timedelta(minutes=R.uniform(5, 120))),
        "u_incident_resolution_time": fmt(resolved),
        "state": state,
        "u_incident_analysis_outcome": outcome,
        "u_event_severity": pick(["Low", "Medium", "High"], [70, 22, 8]),
        "sys_tags": ("null," if in_scope else "SOC,") + CDC_SEV[sev],
        "category": cat,
        "subcategory": pick(["Email", "Endpoint", "Identity", "Network", "Cloud"]),
        "short_description": CDC_DESC.get(cat, "Security event triaged by SOC"),
        "u_analyst_summary": f"Synthetic {cat.lower()} case; triaged by SOC analyst, {outcome.lower()}.",
        "u_detective_controls": pick(["EDR", "SIEM correlation", "Email gateway", "UEBA"]),
        "u_preventive_controls": pick(["MFA", "Conditional access", "URL rewriting", "Application allow-list"]),
        "security_tags": sec_tags,
        "user_country": pick(COUNTRIES, CW),
        "priority": pick(["1 - Critical", "2 - High", "3 - Moderate", "4 - Low"], [3, 10, 37, 50]),
        "original_value": json.dumps({"u_true_positive_classification":
                                      pick(["Confirmed malicious", "Policy breach", "Account compromise"]) if tp else ""}),
        "ingestion_date": created.date(),
    }

def gen_cdc(days):
    rows = []
    for d in range(days, -1, -1):
        frac = day_fraction(d)
        in_scope = int(CDC_VOLUME_PLAN.get(d, R.randint(470, 540)) * frac)
        tp = int(CDC_TP_PLAN.get(d, R.randint(12, 19)) * frac) if d > 0 else max(3, int(16 * frac))
        sev_plan = CDC_SEV_PLAN.get(d, {})
        sev_list = [s for s, k in sev_plan.items() for _ in range(k)]
        sev_list += ["Low"] * max(0, tp - len(sev_list))
        R.shuffle(sev_list)
        for i in range(in_scope):
            is_tp = i < tp
            sev = sev_list[i] if is_tp else pick(["Low", "Medium", "High"], [80, 15, 5])
            rows.append(cdc_row(rand_in_day(d), is_tp, sev))
        # out-of-scope noise: other tenants, cancelled, other categories / tags
        for _ in range(int(R.randint(40, 70) * frac)):
            kind = pick(["tenant", "cancelled", "scope"])
            rows.append(cdc_row(rand_in_day(d), False, "Low",
                                in_scope=(kind != "scope"),
                                tenant="GSOC-EU" if kind == "tenant" else "CDC",
                                cancelled=(kind == "cancelled")))
    return rows

# ================================================================ DBR
DBR_SLOW_CLOSE_DAYS = {2: 5.6, 8: 4.7, 14: 6.4}   # avg hours-to-first-email for cases closed that day

_dbr_n = [0]
def gen_dbr(days):
    parsed, work, impacted, tasks = [], [], [], []
    scen = {}
    for d in range(days, -1, -1):
        for _ in range(max(1, int(R.randint(4, 9) * day_fraction(d)))):
            _dbr_n[0] += 1
            iid = f"DBR{16000 + _dbr_n[0]:07d}"
            parsed.append(_dbr_case(iid, rand_in_day(d)))
    # Agreed: DBR0016338 must NOT be excluded - include it as a normal closed case
    parsed.append(_dbr_case("DBR0016338", rand_in_day(12), force_close_days=3))
    # Scenario cases closed in the last 24h
    for key in ("S2_no_cfcc", "S3_multi_business", "S4_missing_work"):
        _dbr_n[0] += 1
        iid = f"DBR{16000 + _dbr_n[0]:07d}"
        c = _dbr_case(iid, NOW - timedelta(days=3, hours=R.uniform(1, 5)), force_closed_at=NOW - timedelta(hours=R.uniform(1, 6)))
        parsed.append(c); scen[key] = iid

    for c in parsed:
        iid, sub = c["INCIDENTID"], c["u_incsubmitteddatetime"]
        rating = c["_rating"]
        if iid != scen.get("S4_missing_work") and R.random() < 0.97:
            work.append({"PYID": iid, "BIZRISKRATING": rating,
                         "REFERREDBY": pick(["Line Manager", "DLP Team", "Self-reported", "Client"]),
                         "REFERENCEID": f"REF-{R.randint(100000, 999999)}",
                         "INCSUBMITTEDDATETIME": sub, "PXCREATEDATETIME": sub,  # same submit time as the breach record
                         "PXUPDATEDATETIME": c["sys_updated_on"]})
        # business-impacted view: usually 1 row, sometimes several (fan-out risk)
        if R.random() < 0.93 or iid == scen.get("S3_multi_business"):
            n_bu = 3 if iid == scen.get("S3_multi_business") else (pick([1, 2, 3], [80, 15, 5]))
            for bu in R.sample(BUSINESS_UNITS, n_bu):
                impacted.append({"INCIDENTID": iid, "closed_at": c["closed_at"], "state": c["state"],
                                 "u_what_business_impacted": bu, "merged_sbf": f"{bu} - SBF", "count": 1})
        # CFCC review tasks
        if c["state"] == "Resolved-Closed" and iid != scen.get("S2_no_cfcc"):
            st = pick(["Completed", "Open", None], [82, 9, 9])
            if st:
                tasks.append({"INCIDENTID": iid, "u_review_task_type": "cfcc", "state": st,
                              "u_assessment": pick(["No breach", "Client confidentiality breach"], [75, 25]),
                              "u_assessment_privacy": pick(["No privacy breach", "Privacy breach"], [80, 20]),
                              "opened_at": sub + timedelta(hours=6)})
        if R.random() < 0.4:
            tasks.append({"INCIDENTID": iid, "u_review_task_type": "brm", "state": pick(["Completed", "Open"]),
                          "u_assessment": None, "u_assessment_privacy": None, "opened_at": sub + timedelta(hours=8)})
    for c in parsed:
        c.pop("_rating", None)
    return parsed, work, impacted, tasks, scen

def _dbr_case(iid, sub, force_close_days=None, force_closed_at=None):
    rating = pick(["Low", "Medium", "High"], [60, 30, 10])
    if force_closed_at is not None:
        closed = force_closed_at
    else:
        closed = cap(sub + timedelta(days=force_close_days if force_close_days else R.uniform(1, 8)))
    if closed is not None:
        state = pick(["Resolved-Closed", "Resolved-Cancelled - A", "Resolved- Cancelled - D", "Resolved- Cancelled - R"],
                     [90, 4, 3, 3]) if force_closed_at is None else "Resolved-Closed"
    else:
        state = pick(["Pending Assessment", "Under Investigation", "Pending CFCC Review"])
    close_day = (NOW.date() - closed.date()).days if closed else None
    mean_h = DBR_SLOW_CLOSE_DAYS.get(close_day, 3.1)
    email = sub + timedelta(hours=max(0.5, R.gauss(mean_h, 0.5)))
    country = pick(COUNTRIES, CW)
    return {
        "INCIDENTID": iid, "_rating": rating,
        "u_incsubmitteddatetime": sub, "sys_created_on": sub, "opened_at": sub,
        "sys_updated_on": closed or min(NOW, sub + timedelta(hours=2)),
        "closed_at": closed, "state": state,
        "u_view_as_intial_business_impact_risk_assesment": rating,
        "u_data_breached_country": [country],
        "short_description": pick(["Email sent to wrong recipient", "Statement printed to wrong customer",
                                   "Customer data shared with unauthorised party", "Lost document containing client data"]),
        "u_who_what_caused_databreach": [pick(["Human error", "Process gap", "System defect"])],
        "u_action_taken": [pick(["Recall requested", "Recipient confirmed deletion", "Customer notified"])],
        "u_main_trigger_of_incident": [pick(["Misdirected email", "Misdirected post", "Verbal disclosure", "System output"])],
        "u_data_breach_occur_event_type": pick(["Email", "Print", "Verbal", "System"]),
        "u_incident_detailed_information": "Synthetic breach case for testing; no real customer data.",
        "u_insert_dlp_number": f"DLP{R.randint(10000, 99999)}" if R.random() < 0.2 else None,
        "u_initial_email_sent_dt": fmt(email),
    }

# ================================================================ INSIDER
INS_GRAM_PLAN = {1: ["Medium"], 3: ["High"], 9: ["Medium", "Medium"], 17: ["High"]}  # by created_on day
INS_REMEDIATION_NO = {4: 2, 11: 1, 19: 4}
INS_NOISE = ["Threat - SCB weekly sweep", "[UC] Use case validation", "Created for test", "created for test only",
             "Data Exfiltration - Rule 14 triggered", "fusion correlation check"]

_ins_n = [0]
def ins_row(ev, created, desc=None, gram="Low", rem="Yes", state=None, allow_draft=True):
    _ins_n[0] += 1
    age = (NOW - created).total_seconds() / 86400
    if state is None:
        if age >= 5:
            state = pick(["Closed", "Cancelled", "In Progress"], [80, 8, 12])
        else:
            state = pick(["New", "In Progress", "Draft"], [45, 50, 5 if allow_draft else 0])
    closed = cap(created + timedelta(days=R.uniform(1, 9))) if state == "Closed" else None
    if state == "Closed" and closed is None:
        state = "In Progress"
    ov = {"u_insider_assessment_of_gram": gram,
          "u_remediation_plan_controls_in_place": rem,
          "u_actions_taken_by_insider": pick(["Forwarded files to personal email", "Bulk download from SharePoint",
                                              "Accessed records without business need", "Printed confidential reports"]),
          "u_insider_incident_categories": pick(["Data theft", "Policy violation", "Fraud", "Negligence"]),
          "u_source_incident_id": f"DLP{R.randint(10000, 99999)}"}
    if state == "Closed":
        ov["close_notes"] = pick(["Staff counselled; access reviewed.", "No malicious intent found; training assigned.",
                                  "Referred to HR; access revoked."])
    return {"id": f"INT{2000000 + _ins_n[0]:07d}", "event_generation_time": ev, "created_on": created,
            "opened_at": created, "sys_updated_on": closed or min(NOW, created + timedelta(hours=1)),
            "closed_at": closed, "state": state,
            "incident_analysis_outcome": pick(["Confirmed", "Unsubstantiated", "Under review"], [40, 30, 30]),
            "short_description": desc or pick(["Unusual data download by employee", "Email forwarding to personal account",
                                               "Access to sensitive records outside role", "Removable media usage alert"]),
            "subcategory": pick(["Data theft", "Policy violation", "Fraud", "Sabotage", "Negligence"]),
            "impacted_country": pick(COUNTRIES, CW),
            "secure_notes": f"Staff ID E{R.randint(10000, 99999)} flagged by UEBA; details restricted.",
            "contact_type": pick(["Alert", "Email", "Self-service", "Phone"]),
            "original_value": json.dumps(ov)}

def gen_insider(days):
    rows, scen = [], {}
    for d in range(days, -1, -1):
        n = max(1, int(R.randint(2, 6) * day_fraction(d)))
        grams = INS_GRAM_PLAN.get(d, [])
        nos = INS_REMEDIATION_NO.get(d, 0)
        for i in range(n + len(grams)):
            created = rand_in_day(d)
            lag = timedelta(hours=R.uniform(0.2, 8)) if R.random() < 0.85 else timedelta(days=R.uniform(1, 3))
            ev = created - lag
            planned = i < len(grams) or i < nos
            rows.append(ins_row(ev, created, gram=grams[i] if i < len(grams) else "Low",
                                rem="No" if i < nos else "Yes",
                                state=None if not planned else ("Closed" if d >= 10 else "In Progress")))
        if R.random() < 0.25:   # noise rows that the filters must remove
            c = rand_in_day(d)
            rows.append(ins_row(c - timedelta(hours=1), c, desc=pick(INS_NOISE), gram="High"))
    # S1: late-logged High GRAM case - event 2 days ago, logged in the last few hours
    c = NOW - timedelta(hours=R.uniform(1, 4))
    r = ins_row(c - timedelta(days=2, hours=3), c, gram="High", state="New"); rows.append(r); scen["S1_late_logged_high"] = r["id"]
    # S8: closed in last 24h with close notes (checks column alignment)
    c = NOW - timedelta(days=4)
    r = ins_row(c - timedelta(hours=2), c, state="Closed"); r["closed_at"] = NOW - timedelta(hours=3)
    r["sys_updated_on"] = r["closed_at"]; rows.append(r); scen["S8_closed_with_notes"] = r["id"]
    # S9: capital-F 'Fusion' noise row that the case-sensitive filter does NOT catch
    c = NOW - timedelta(hours=5)
    r = ins_row(c - timedelta(hours=1), c, desc="Fusion correlation check", state="New"); rows.append(r); scen["S9_capital_fusion"] = r["id"]
    # S10: opened 3 days ago, later cancelled - never reaches a Closed slice (reconciliation test)
    c = NOW - timedelta(days=3)
    r = ins_row(c - timedelta(hours=1), c, state="Cancelled"); r["sys_updated_on"] = NOW - timedelta(hours=6)
    rows.append(r); scen["S10_cancelled_after_open"] = r["id"]
    return rows, scen

# ================================================================ CTPS
CTPS_VOLUME_PLAN = {5: 10, 6: 15, 8: 21, 11: 7, 14: 16}
CTPS_SEV_PLAN = {0: {"Medium": 2}, 2: {"Medium": 4}, 3: {"High": 3},
                 9: {"Medium": 1, "High": 2}, 12: {"Medium": 5}, 18: {"High": 1}}

_ctps_n = [0]
def ctps_row(ev, sev, cancelled=False):
    _ctps_n[0] += 1
    age = (NOW - ev).total_seconds() / 86400
    state = "Cancelled" if cancelled else (pick(["Closed", "In Progress"], [85, 15]) if age >= 4
                                            else pick(["New", "In Progress", "Closed"], [40, 45, 15]))
    closed = cap(ev + timedelta(days=R.uniform(0.5, 6))) if state == "Closed" else None
    if state == "Closed" and closed is None:
        state = "In Progress"
    created = min(NOW, ev + timedelta(hours=R.uniform(0.3, 3)))
    ov = {"u_ctpi_data.u_third_party_identified": pick(["Yes", "No"], [80, 20]),
          "u_ctpi_data.u_impacted_third_party": pick(VENDORS),
          "u_ctpi_data.u_threat_actor_name_threat_actor_details": pick(["Unattributed", "Ransomware affiliate (synthetic)",
                                                                       "Credential-phishing crew (synthetic)"])}
    return {"id": f"CTP{3000000 + _ctps_n[0]:07d}", "event_generation_time": fmt(ev), "created_on": created,
            "sys_updated_on": closed or created, "closed_at": fmt(closed), "state": state,
            "incident_analysis_outcome": pick(["True Positive", "False Positive", "Under review"], [60, 15, 25]),
            "event_severity": {"High": "2 - High", "Medium": "3 - Medium", "Low": "4 - Low"}[sev],
            "impacted_country": pick(COUNTRIES, CW),
            "short_description": pick(["Supplier reported security incident", "Third-party data exposure",
                                       "Phishing campaign impersonating vendor", "Vendor service compromise"]),
            "subcategory": pick(["Vendor breach", "Phishing via supplier", "Data exposure", "Service outage"]),
            "original_value": json.dumps(ov)}

def gen_ctps(days):
    rows = []
    for d in range(days, -1, -1):
        sev_plan = CTPS_SEV_PLAN.get(d, {"Medium": 1} if R.random() < 0.4 else {})
        sev_list = [s for s, k in sev_plan.items() for _ in range(k)]
        vol = CTPS_VOLUME_PLAN.get(d, max(len(sev_list), int(R.randint(2, 5) * day_fraction(d))))
        vol = max(vol, len(sev_list))
        sev_list += ["Low"] * (vol - len(sev_list))
        for s in sev_list:
            rows.append(ctps_row(rand_in_day(d), s))
        if R.random() < 0.2:
            rows.append(ctps_row(rand_in_day(d), "Medium", cancelled=True))
    return rows

# ================================================================ DLP
# DLP grade scale (grade_or_rating), as provided by the Fusion team
DLP_GRADES = {"Very High": ["5C", "5D", "5E"],
              "High":      ["5A", "5B", "4C", "4D", "4E"],
              "Medium":    ["4A", "4B", "3B", "3C", "3D", "3E", "2E"],
              "Low":       ["3A", "2A", "2B", "2C", "2D", "1A", "1B", "1C", "1D", "1E"]}
DLP_ESC_PLAN   = {2: 18, 6: 24, 10: 33, 14: 28}     # escalated cases per day that count (after exclusions)
DLP_GRADE_PLAN = {0: ["4B"],                        # today: 1 Medium            -> score 10
                  1: ["3C", "4A", "5A", "4D", "5B"],  # 2 Medium + 3 High          -> 50 (was 10 before the v3 fix)
                  4: ["4A", "4B", "3B", "3C", "3D", "2E"],  # 6 Medium              -> 45
                  8: ["5D"],                        # 1 Very High only           -> counted by neither group (open question)
                  12: ["4A", "3D", "3E", "2E"]}     # 4 Medium                   -> 21
DLP_POLICIES = ["ms_cdc_customer_data", "ms_email_external_pii", "ms_usb_block", "ms_cloud_upload_pci"]
DLP_EXCLUDED_POLICIES = ["ms_bwo_restricted_Auto", "ms_bwo_confidential_Auto", "ms_bwo1_print_pci_pii", "ms_bwo2_print_pci_pii"]
DLP_GROUPS = ["DLP Incident Management - SG", "DLP Incident Management - IN", "DLP Incident Management - HK"]

def random_grade():
    band = pick(["Non-Event", "Low", "Medium", "High"], [30, 66.5, 3, 0.5])
    return band if band == "Non-Event" else pick(DLP_GRADES[band])

_dlp_n = [0]
def dlp_case(esc, grade=None, closed=None, group=None, policy=None, priority=None):
    """One DLP event (rpt_dlp_incidents) and its escalated case (rpt_dlp_actions)."""
    _dlp_n[0] += 1
    eid = f"DLPE{4000000 + _dlp_n[0]:07d}"
    ev = esc - timedelta(hours=R.uniform(1, 6))
    if closed is None:
        status = pick(["Resolved", "Open", "Pending LM Response"], [80, 10, 10])
        closed = cap(esc + timedelta(days=R.uniform(0.3, 5))) if status == "Resolved" else None
        if status == "Resolved" and closed is None:
            status = "Pending LM Response"
    else:
        status = "Resolved"
    group = group if group is not None else pick(DLP_GROUPS)
    policy = policy if policy is not None else pick(DLP_POLICIES)
    inc = {"id": eid, "location_country": pick(COUNTRIES, CW), "created_at": ev, "updated_at": min(NOW, ev + timedelta(hours=1)),
           "original_value": json.dumps({"u_policy": policy} if policy != "" else {})}
    ov = {"u_remedial_action": pick(["File deleted", "Access revoked", "Training assigned"]),
          "u_first_response_from_lm": pick(["Acknowledged; business need confirmed", "Not aware; will follow up", "Confirmed accidental"])}
    if group != "":
        ov["assignment_group.name"] = group
    act = {"case_id": f"DLP{5000000 + _dlp_n[0]:07d}", "event_id": eid, "date_escalated": esc,
           "closed_at": closed, "status": status,
           "resolution": pick(["Closed - Remediated", "Closed - No action required", "Closed - Escalated to DBR"]) if closed else None,
           "grade_or_rating": grade or random_grade(),
           "priority": priority if priority is not None else pick(["1 - Critical", "2 - High", "3 - Moderate", "4 - Low", ""], [3, 12, 45, 35, 5]),
           "incident_trigger": pick(["Email to personal address", "USB copy", "Cloud upload", "Print of confidential file"]),
           "data_breach_incident": f"DBR{R.randint(16000, 16400):07d}" if R.random() < 0.08 else None,
           "created_at": esc, "updated_at": closed or esc,
           "original_value": json.dumps(ov)}
    return inc, act

def gen_dlp(days):
    incidents, actions = [], []
    def add(pair):
        incidents.append(pair[0]); actions.append(pair[1])
    for d in range(days, -1, -1):
        counted = DLP_ESC_PLAN.get(d, R.randint(5, 9))
        counted = max(1, int(counted * day_fraction(d)))
        for i in range(counted):
            blank = R.random() < 0.06           # blank group / policy: must still count (v3 fix)
            add(dlp_case(rand_in_day(d), group="" if blank else None, policy="" if (blank and R.random() < 0.5) else None))
        for _ in range(R.randint(0, 2)):         # excluded: Korea group
            add(dlp_case(rand_in_day(d), group="DLP Incident Management - KOREA"))
        for _ in range(R.randint(0, 1)):         # excluded: one of the four policies
            add(dlp_case(rand_in_day(d), policy=pick(DLP_EXCLUDED_POLICIES)))
    # planted grade scenarios: closed on a specific day
    for d, grades in DLP_GRADE_PLAN.items():
        for g in grades:
            closed = rand_in_day(d)
            # Korea group so these planted rows do not change the escalation counts
            add(dlp_case(closed - timedelta(days=R.uniform(0.5, 2)), grade=g, closed=closed,
                         group="DLP Incident Management - KOREA"))
    # drop escalations that would sit in the future
    keep = [i for i, a in enumerate(actions) if a["date_escalated"] <= NOW]
    return [incidents[i] for i in keep], [actions[i] for i in keep]

# ================================================================ PROOFPOINT
PP_SEV_RAW = ["High", "HIGH - Confidential", "Medium", "Med", "medium", "Low", "low risk", "Info"]
PP_SEV_W   = [ 6,      3,                     12,       4,     4,        40,    16,         15]

_pp_n = [0]
def pp_row(ts, sev=None, folder=None):
    _pp_n[0] += 1
    sev = sev or pick(PP_SEV_RAW, PP_SEV_W)
    folder = folder or pick(["SC-DLP", "Spam", "Malware"], [85, 10, 5])
    ing = min(NOW, ts + timedelta(minutes=R.uniform(1, 30)))
    iid = f"PPT-{6000000 + _pp_n[0]}"
    return {"eh_timestamp": ing, "ingestion_timestamp": ing, "ingestion_date": ing.date(),
            "Incident_date_time": fmt(ts), "incident_id": iid, "Severity": sev, "Quarantine_Folder": folder,
            "value": json.dumps({"incident_id": iid, "severity": sev, "folder": folder})}

def gen_proofpoint(days):
    rows = []
    for d in range(days, -1, -1):
        for _ in range(int(R.randint(30, 60) * day_fraction(d))):
            ts = rand_in_day(d)
            r = pp_row(ts)
            if r["eh_timestamp"] >= NOW:
                continue
            rows.append(r)
            if R.random() < 0.1:   # re-ingested duplicate, same incident
                dup = dict(r); dup["ingestion_timestamp"] = min(NOW, r["ingestion_timestamp"] + timedelta(hours=2))
                rows.append(dup)
    # S13: High-severity spike in the last hour
    for _ in range(15):
        rows.append(pp_row(NOW - timedelta(minutes=R.uniform(35, 59)), sev="High", folder="SC-DLP"))
    return rows

# ================================================================ WATCHTOWR
PRODUCTS = ["Edge VPN appliance", "Managed file transfer gateway", "Web application server",
            "Remote access portal", "Email security gateway", "Load balancer admin console"]
ISSUES = ["authentication bypass", "remote code execution", "path traversal", "memory disclosure", "SSRF"]

def gen_watchtowr(n_hunts=24, n_findings=110):
    hunts, findings, cves = [], [], []
    for h in range(n_hunts):
        hid = 700000 + h
        created = NOW - timedelta(days=R.uniform(2, 60))
        if h % 6 == 5:
            title = f"Exposed management interfaces ({pick(['Generic', 'Admin portals'])})"
        else:
            cve = f"CVE-2026-{R.randint(20000, 49999)}"
            cves.append(cve)
            title = f"{pick(PRODUCTS)} {pick(ISSUES)} ({cve})"
        impacted = R.random() < 0.25 and h != 3
        flips = (h == 3)                       # S12: flips to Impacted in the latest snapshot
        snap = created
        while snap <= NOW:
            latest = snap + timedelta(days=3) > NOW
            hit = (impacted or (flips and latest))
            hunts.append({"id": hid, "type": "rapid_reaction", "hunt_request_type": "emerging_threat",
                          "title": title, "created_at": created, "updated_at": snap,
                          "total_findings": R.randint(1, 6) if hit else 0,
                          "total_assets": R.randint(1, 4) if hit else 0,
                          "status": "completed" if (NOW - created).days > 5 else "in_progress",
                          "rapid_exposure_mechanism": "Version fingerprinting and safe exploit check",
                          "ingestion_date": snap.date(), "ingestion_timestamp": snap})
            snap += timedelta(days=3)
    for f in range(n_findings):
        fid = 900000 + f
        cvss = round(R.uniform(3.0, 10.0), 1)
        sev = "critical" if cvss >= 9 else "high" if cvss >= 7 else "medium" if cvss >= 4 else "low"
        created = NOW - timedelta(days=R.uniform(1, 90))
        bu = pick(BUSINESS_UNITS)
        host = f"{pick(['vpn', 'mft', 'web', 'portal', 'mail', 'lb'])}{R.randint(1, 40):02d}.example-bank.test"
        status = pick(["open", "remediated", "accepted_risk"], [55, 35, 10])
        affected = {"data": {"type": "asset", "id": f"asset-{fid}", "status": "active", "created_at": fmt(created),
                             "metadata": {}, "businessUnits": [{"id": BUSINESS_UNITS.index(bu) + 1, "name": bu}],
                             "ip": f"203.0.113.{R.randint(1, 254)}", "ip_id": R.randint(1, 9999), "port": pick([443, 8443, 22, 80]),
                             "banner": None, "service": pick(["https", "ssh", "http"]), "state": "live",
                             "last_seen_at": fmt(NOW - timedelta(hours=R.uniform(1, 48))), "name": host,
                             "source": "discovery", "discovery_reason": "DNS enumeration",
                             "criticality": pick(["high", "medium", "low"], [30, 50, 20]), "customProperties": [],
                             "engineSettings": {}, "platform": "internet", "url": f"https://{host}",
                             "owner": f"{bu} infrastructure", "provider": pick(["On-prem", "Azure", "AWS"])}}
        snap = created
        while snap <= NOW:
            findings.append({"id": fid, "title": f"{pick(PRODUCTS)} {pick(ISSUES)}", "created_at": created,
                             "cvssv3_score": cvss, "severity": sev, "state": "closed" if status == "remediated" else "open",
                             "status": status, "description": "Synthetic finding for testing.",
                             "impact": "Potential exposure of internet-facing service.",
                             "recommendation": "Apply vendor patch or restrict exposure.",
                             "tags": [{"id": 1, "name": pick(["internet-facing", "critical-asset", "legacy"])}],
                             "cve_id": pick(cves) if cves and R.random() < 0.6 else None,
                             "epss_score": round(R.uniform(0.001, 0.95), 3),
                             "last_seen": snap, "affected": affected, "criticality": affected["data"]["criticality"],
                             "age": (NOW - created).days, "last_status_updated_at": snap,
                             "ingestion_date": snap.date(), "ingestion_timestamp": snap,
                             "query_update_to_timestamp": snap})
            snap += timedelta(days=R.choice([5, 10, 20]))
    return hunts, findings


# COMMAND ----------

# Writer: converts Python rows to the table's exact types and appends.
# Columns not supplied are left NULL (Delta fills missing columns on append).
from pyspark.sql import types as T

def _coerce(v, dt):
    if v is None:
        return None
    if isinstance(dt, T.StringType):
        if isinstance(v, datetime): return fmt(v)
        if isinstance(v, (list, dict)): return json.dumps(v)
        return str(v)
    if isinstance(dt, T.TimestampType):
        return v if isinstance(v, datetime) else datetime.strptime(v, "%Y-%m-%d %H:%M:%S")
    if isinstance(dt, T.DateType):
        return v.date() if isinstance(v, datetime) else v
    if isinstance(dt, (T.LongType, T.IntegerType)): return int(v)
    if isinstance(dt, T.DoubleType): return float(v)
    if isinstance(dt, T.BooleanType): return bool(v)
    if isinstance(dt, T.StructType):
        return tuple(_coerce(v.get(f.name), f.dataType) for f in dt.fields) if isinstance(v, dict) else v
    if isinstance(dt, T.ArrayType):
        return [_coerce(x, dt.elementType) for x in v]
    if isinstance(dt, T.MapType):
        return {k: _coerce(x, dt.valueType) for k, x in v.items()}
    return v

def write(table, rows, chunk=5000):
    if not rows:
        print(f"{table:34s} 0 rows"); return
    by_lower = {f.name.lower(): f for f in spark.table(table).schema.fields}
    keys, seen = [], set()
    for r in rows:
        for k in r:
            if k.lower() not in seen:
                if k.lower() not in by_lower:
                    raise KeyError(f"{table}: column {k} not in table schema")
                seen.add(k.lower()); keys.append(k)
    fields = [by_lower[k.lower()] for k in keys]
    schema = T.StructType([T.StructField(f.name, f.dataType, True) for f in fields])
    for i in range(0, len(rows), chunk):
        data = [tuple(_coerce(r.get(k), f.dataType) for k, f in zip(keys, fields)) for r in rows[i:i + chunk]]
        spark.createDataFrame(data, schema).write.mode("append").saveAsTable(table)
    print(f"{table:34s} {len(rows):7,d} rows")

# COMMAND ----------

# Generate and load everything
cdc = gen_cdc(DAYS)
dbr_parsed, dbr_work, dbr_impacted, dbr_tasks, dbr_scen = gen_dbr(DAYS)
insider, ins_scen = gen_insider(DAYS)
ctps = gen_ctps(DAYS)
dlp_incidents, dlp_actions = gen_dlp(DAYS)
proofpoint = gen_proofpoint(DAYS)
hunts, findings = gen_watchtowr()

# ---- Explicit cross-domain references (used by 05_correlation)
# Some DBR cases quote the DLP case that triggered them; some Insider cases quote their source DLP case.
import bisect
_dlp_sorted = sorted(((a["date_escalated"], a["case_id"]) for a in dlp_actions), key=lambda x: x[0])
_dlp_times = [t for t, _ in _dlp_sorted]
def _dlp_before(ts, max_days):
    lo = bisect.bisect_left(_dlp_times, ts - timedelta(days=max_days)); hi = bisect.bisect_right(_dlp_times, ts)
    return _dlp_sorted[R.randrange(lo, hi)][1] if hi > lo else None
for c in dbr_parsed:
    if R.random() < 0.15:
        ref = _dlp_before(c["u_incsubmitteddatetime"], 3)
        if ref: c["u_insert_dlp_number"] = ref
for r in insider:
    if R.random() < 0.20:
        ref = _dlp_before(r["created_on"], 2)
        if ref:
            ov = json.loads(r["original_value"]); ov["u_source_incident_id"] = ref; r["original_value"] = json.dumps(ov)
# S18: a three-domain chain - DLP case (d4) -> Insider case (d3) -> open DBR case (d2), all referencing the DLP case
_chain_dlp = next((a for a in dlp_actions if (NOW.date() - a["date_escalated"].date()).days == 4), None)
_chain_ins = next((r for r in insider if (NOW.date() - r["created_on"].date()).days == 3 and r["state"] not in ("Cancelled", "Closed")
                   and not any(x in r["short_description"] for x in ["fusion", "Fusion", "Threat - SCB", "[UC]", "test", "Exfiltration"])), None)
_chain_dbr = next((c for c in dbr_parsed if (NOW.date() - c["u_incsubmitteddatetime"].date()).days == 2), None)
if _chain_dlp and _chain_ins and _chain_dbr:
    ov = json.loads(_chain_ins["original_value"]); ov["u_source_incident_id"] = _chain_dlp["case_id"]
    _chain_ins["original_value"] = json.dumps(ov)
    _chain_dbr.update({"u_insert_dlp_number": _chain_dlp["case_id"], "closed_at": None, "state": "Under Investigation"})
    dbr_scen["S18_chain"] = f'{_chain_dlp["case_id"]} -> {_chain_ins["id"]} -> {_chain_dbr["INCIDENTID"]}'

write("snow_latest_incident", cdc)
write("snow_latest_record_parsed_view", dbr_parsed)
write("pc_scb_mdbn_work", dbr_work)
write("dbr_business_impacted_view", dbr_impacted)
write("snow_dbr_tasks", dbr_tasks)
write("rpt_intr_incidents", insider)
write("rpt_ctpi_incidents", ctps)
write("rpt_dlp_incidents", dlp_incidents)
write("rpt_dlp_actions", dlp_actions)
write("proofpoint_dlp", proofpoint)
write("watchtowr_hunts", hunts)
write("watchtowr_findings", findings)

# Raw Proofpoint feed for DLP DEFCON (production: data_cyber_prod_ea.proofpoint.proofpoint_dlp).
# Volumes are 11k-31k alerts a day, so the rows are generated inside Spark rather than in Python.
PP_RAW_PLAN = {3: 17500, 7: 22000, 11: 27500, 15: 31500}   # counted alerts per day; others 11k-14.5k
pp_days = []
for d in range(30, -1, -1):
    frac = day_fraction(d)
    n = int(PP_RAW_PLAN.get(d, R.randint(11000, 14500)) * frac)
    pp_days.append((d, day_start(d), int((day_end(d) - day_start(d)).total_seconds()) - 1, n, int(n * 0.03), int(n * 0.10)))
spark.createDataFrame(pp_days, "d INT, day_start TIMESTAMP, secs INT, n_counted INT, n_undeliverable INT, n_noreg INT") \
     .createOrReplaceTempView("pp_days")
spark.sql("""
INSERT INTO proofpoint_dlp_raw
SELECT ts, CAST(ts AS DATE), ts,
       to_json(named_struct(
         'guid', uuid(),
         'ts', date_format(ts, 'yyyy-MM-dd HH:mm:ss'),
         'msg', named_struct('header', named_struct('subject', subject)),
         'filter', named_struct('modules', named_struct('regulation', named_struct('rules',
                     array(named_struct('severity', severity)))))
       )),
       CAST(NULL AS STRING)
FROM (
  SELECT timestampadd(SECOND, CAST(rand() * secs AS INT), day_start) AS ts,
         CASE WHEN kind = 'undeliverable' THEN 'Undeliverable: Quarterly statement' ELSE 'Client report attached' END AS subject,
         CASE WHEN kind = 'noreg' THEN CAST(NULL AS STRING)
              ELSE element_at(array('low', 'medium', 'high'), CAST(rand() * 3 AS INT) + 1) END AS severity
  FROM (
    SELECT day_start, secs, 'counted' AS kind, explode(sequence(1, greatest(n_counted, 1))) AS i FROM pp_days WHERE n_counted > 0
    UNION ALL SELECT day_start, secs, 'undeliverable', explode(sequence(1, greatest(n_undeliverable, 1))) FROM pp_days WHERE n_undeliverable > 0
    UNION ALL SELECT day_start, secs, 'noreg', explode(sequence(1, greatest(n_noreg, 1))) FROM pp_days WHERE n_noreg > 0
  )
)
""")
print(f"{'proofpoint_dlp_raw':34s} {spark.table('proofpoint_dlp_raw').count():7,d} rows")

SCENARIOS = {**dbr_scen, **ins_scen, "S12_hunt_flip": 700003}
print("\nScenario record IDs:", json.dumps(SCENARIOS, indent=2))

# COMMAND ----------

# MAGIC %md
# MAGIC ## Validate the planted scenarios
# MAGIC Each query should return the value in its comment. `d` counts calendar days back from today.

# COMMAND ----------

checks = {
 "S7  CDC TP count on d4 (expect 20)": """
   SELECT count(*) FROM snow_latest_incident
   WHERE u_tenant='CDC' AND state!='Cancelled' AND sys_tags LIKE 'null%'
     AND category IN ('Social','Malware','Hacking','Misuse','Error')
     AND u_incident_analysis_outcome='True Positive'
     AND date(u_event_generation_time)=date_sub(current_date(),4)""",
 "S5  CTPS High on d3 (expect 3)": """
   SELECT count_if(event_severity='2 - High') FROM rpt_ctpi_incidents
   WHERE state!='Cancelled' AND date(event_generation_time)=date_sub(current_date(),3)""",
 "S6  CTPS volume d5 / d6 (expect 10 / 15)": """
   SELECT concat(count_if(date(event_generation_time)=date_sub(current_date(),5)),' / ',
                 count_if(date(event_generation_time)=date_sub(current_date(),6)))
   FROM rpt_ctpi_incidents WHERE state!='Cancelled'""",
 "S3  business-impacted rows for S3 case (expect 3)": f"""
   SELECT count(*) FROM dbr_business_impacted_view WHERE INCIDENTID='{SCENARIOS["S3_multi_business"]}'""",
 "S2  completed CFCC tasks for S2 case (expect 0)": f"""
   SELECT count(*) FROM snow_dbr_tasks WHERE INCIDENTID='{SCENARIOS["S2_no_cfcc"]}' AND u_review_task_type='cfcc' AND state='Completed'""",
 "S4  work rows for S4 case (expect 0)": f"""
   SELECT count(*) FROM pc_scb_mdbn_work WHERE PYID='{SCENARIOS["S4_missing_work"]}'""",
 "S1  late-logged case: event >24h ago, logged <24h (expect 1+)": """
   SELECT count(*) FROM rpt_intr_incidents
   WHERE created_on >= current_timestamp() - INTERVAL 24 HOURS
     AND event_generation_time < current_timestamp() - INTERVAL 24 HOURS""",
 "S13 Proofpoint High SC-DLP in last hour (expect 15+)": """
   SELECT count(DISTINCT incident_id) FROM proofpoint_dlp
   WHERE Severity='High' AND Quarantine_Folder='SC-DLP'
     AND CAST(Incident_date_time AS TIMESTAMP) >= current_timestamp() - INTERVAL 1 HOUR""",
 "S14 DLP High grades closed d1 (expect 3+)": """
   SELECT count_if(grade_or_rating rlike '(5A|5B|4C|4D|4E)') FROM rpt_dlp_actions
   WHERE date(closed_at) = date_sub(current_date(), 1)""",
 "S15 DLP counted escalations d6 (expect 24)": """
   SELECT count(*) FROM rpt_dlp_actions a JOIN rpt_dlp_incidents i ON a.event_id = i.id
   WHERE date(a.date_escalated) = date_sub(current_date(), 6)
     AND coalesce(get_json_object(a.original_value, '$["assignment_group.name"]'), '') <> 'DLP Incident Management - KOREA'
     AND coalesce(i.original_value:u_policy::string, '') NOT IN
         ('ms_bwo_restricted_Auto','ms_bwo_confidential_Auto','ms_bwo1_print_pci_pii','ms_bwo2_print_pci_pii')""",
 "S16 Proofpoint raw counted alerts d7 (expect 22000)": """
   SELECT count(value:guid) FROM proofpoint_dlp_raw
   WHERE value:msg.header.subject::string NOT LIKE 'Undeliverable:%'
     AND value:filter.modules.regulation.rules[0].severity IS NOT NULL
     AND date(value:ts::timestamp) = date_sub(current_date(), 7)""",
 "--  DBR0016338 present (expect 1)": """
   SELECT count(*) FROM snow_latest_record_parsed_view WHERE INCIDENTID='DBR0016338'""",
}
for name, q in checks.items():
    print(f"{name:62s} -> {spark.sql(q).collect()[0][0]}")

# COMMAND ----------

# MAGIC %md
# MAGIC ## Optional · simulate live arrivals
# MAGIC Run this cell on a schedule (e.g. a job every 15 minutes) to append fresh incidents, so the dashboard and alerts have something new to show between full reloads.

# COMMAND ----------

def trickle(minutes=15, cdc_n=8, ctps_n=1, ins_n=1, pp_n=6, high=False):
    """Append a small batch of incidents with event times in the last `minutes`."""
    global NOW
    NOW = spark.sql("SELECT current_timestamp() AS now").collect()[0]["now"].replace(tzinfo=None, microsecond=0)
    _cdc_n[0] += int(NOW.timestamp()) % 100000 * 10      # avoid ID clashes with earlier loads
    _ctps_n[0] += int(NOW.timestamp()) % 100000 * 10
    _ins_n[0] += int(NOW.timestamp()) % 100000 * 10
    _pp_n[0] += int(NOW.timestamp()) % 100000 * 10
    t = lambda: NOW - timedelta(minutes=R.uniform(0.5, minutes))
    write("snow_latest_incident", [cdc_row(t(), i == 0, "High" if (high and i == 0) else "Low") for i in range(cdc_n)])
    write("rpt_ctpi_incidents", [ctps_row(t(), "Medium") for _ in range(ctps_n)])
    write("rpt_intr_incidents", [ins_row(t() - timedelta(hours=1), t(), state="New") for _ in range(ins_n)])
    write("proofpoint_dlp", [pp_row(t()) for _ in range(pp_n)])

# trickle()              # normal activity
# trickle(high=True)     # include a new CDC High true positive (should raise an alert)

# COMMAND ----------

# MAGIC %md
# MAGIC ## Next
# MAGIC 1. Optional: run `unified_incident_v5.sql`, `defcon_v5.sql` and `proofpoint_watchtowr.sql` in the SQL editor to inspect the source logic on these tables.
# MAGIC 2. Continue with **01_reference_tables**, then **02_silver_history** (backfill).

