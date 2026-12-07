FUSION ROC · UNITY CATALOG PAGES
Three glossary pages for the Fusion Cyber Resilience domain. For each page: title, summary, synonyms, body text, assets to link, owners. The body is plain text with no tables; paste it as written.
Logic as built: unified incident script v4, DEFCON v4, decisions agreed with the Fusion team up to 2 Dec 2026.


==================================================
PAGE 1 · DEFCON
==================================================

Title: DEFCON

Summary: Fusion ROC's daily threat-level score, from 4 (baseline) to about 10 (critical), for each security domain and overall.

Synonyms: threat level, posture, alert level, Fusion DEFCON, defcon score

Body:

DEFCON is a score that shows how far today's security activity is above normal. Each of the five security domains (CDC, DBR, Insider, CTPS and DLP) gets its own score every day, and the five are combined into one FUSION score for the bank. Higher is worse.

Bands. A score of 4 is Baseline, meaning normal activity. Above 4 up to 7 is Elevated: above normal, keep watching. Above 7 up to 9 is High: significantly above normal. Above 9 is Critical: severe, escalate.

How a domain score is calculated. Each domain turns a few measures of the day into points, adds them up, and divides by a base plus a weight that grows with severity. A normal day always works out to 4. Every score comes with a plain-English reason, for example "Elevated due to at least one high incident".

CDC is raised by the severity of true-positive incidents (Critical, High, Medium and S@R), by total incident volume, and by the number of true positives. It counts by event date.

DBR is raised when the average time from case submission to the first email gets longer, for Low and Medium risk cases. Four hours or less is normal; six hours or more is the worst band. It counts by the day the case closed.

Insider is raised by the GRAM assessment of new cases (High or Medium) and by cases without remediation controls in place. It counts by the day the case was logged.

CTPS is raised by the severity of incidents (Medium or High) and by daily volume. Five or fewer a day is normal; more than twenty is the worst band. It counts by event date.

DLP is raised by the grades of closed cases (Medium grades, and High or Very High grades), by the number of escalated cases (ten or fewer a day is normal), and by Proofpoint regulation-alert volume (15,000 or fewer a day is normal). Escalations from the Korea assignment group and four specific policies are excluded.

How FUSION is calculated. First a weighted blend: CTPS counts for 0.44, and CDC, DBR, Insider and DLP for 0.14 each. The result is never below 4.0. These weights are signed off by the Fusion team and will change as more domains are added. Then escalation overrides apply, the first matching one wins: if any domain is above 9, or two or more domains are above 7, FUSION is at least 9.1 (Critical); if four or more domains are Elevated, FUSION is at least 6.1; if three domains are Elevated, FUSION is at least 5.1.

Today so far versus final. The today-so-far score is recomputed at every refresh and can only rise during the day, because counts grow. The final score for each completed day is fixed at the 06:00 GMT close. All days are GMT; "yesterday" means 00:00 to 23:59 GMT yesterday.

Where it is used: the dashboard gauge and domain tiles, alert R1 (FUSION changes band) and alert R2 (a domain moves up a band), the headline of the 9 AM report, and Genie questions about the threat level.

Open point: the CTPS severity ladder is under review with the CTPS team. Today's logic stays unchanged until they confirm.

Link these assets: mv_defcon_live, mv_defcon_daily, gold_defcon_live, gold_defcon_daily, ref_weights, ref_alert_rules

Owners: Fusion SA team (business rules); Databricks build team (implementation)


==================================================
PAGE 2 · SEVERITY LADDER
==================================================

Title: Severity ladder

Summary: One common severity scale for every Fusion domain: Critical, then High, Medium, S@R and Low.

Synonyms: severity, priority, criticality, risk level, severity rank, S@R, Service@Risk

Body:

All Fusion incidents use one common severity scale, from most to least severe: Critical (rank 1), High (rank 2), Medium (rank 3), S@R (rank 4) and Low (rank 5). Sort by severity rank, where 1 is the most severe. "Major", "serious" or "notable" incidents means Critical and High together.

S@R means Service@Risk. It is used by CDC only and ranks between Medium and Low. The "1." in front of it in the source tag has no meaning.

Single Critical or High incidents do not raise alerts on their own, because initial severities can be false alarms (a DBR initial rating reflects the reporter's view; a CDC incident first marked Critical or High often ends as Low). Instead, alert R10 fires when Critical or High incidents are logged on the same GMT day in more than 3 domains.

How each source maps to the scale.

CDC uses the tag in sys_tags: "2. Critical" becomes Critical, "3. High" becomes High, "4. Medium" becomes Medium, "1. S@R" becomes S@R, and "5. Low" becomes Low.

DBR uses the business risk rating for closed cases and the initial risk assessment for open cases. High, Medium and Low map directly.

Insider uses the GRAM assessment. High, Medium and Low map directly.

CTPS uses event_severity: "1 - Critical" becomes Critical, "2 - High" becomes High, "3 - Medium" becomes Medium, and "4 - Low" becomes Low.

DLP uses the grade grid in grade_or_rating. Very High grades (5C, 5D, 5E) become Critical. High grades (5A, 5B, 4C, 4D, 4E) become High. Medium grades (4A, 4B, 3B, 3C, 3D, 3E, 2E) become Medium. Low grades (3A, 2A to 2D, 1A to 1E) become Low. Cases graded Non-Event are not counted as incidents. In DLP DEFCON, Very High grades are counted together with High.

Where it is stored: the mapping lives in the table ref_severity_map, one row per source value. Change it there; no code change is needed. Every incident in silver_unified_incident carries severity_norm and severity_rank from this table.

Link these assets: ref_severity_map, mv_incidents, silver_unified_incident

Owners: Fusion SA team


==================================================
PAGE 3 · FUSION DOMAINS
==================================================

Title: Fusion domains

Summary: The five security domains scored in DEFCON, plus the two signals shown alongside them.

Synonyms: domain, area, team, function, CDC, DBR, Insider, CTPS, DLP

Body:

Fusion ROC tracks five security domains. All five are scored in DEFCON.

CDC (Cyber Defence Centre) monitors, detects and responds to cyber events. An incident counts when it belongs to the CDC tenant and falls in the categories Social, Malware, Hacking, Misuse or Error; closed incidents must be true positives. Incidents are reported by the date they were logged.

DBR (Data Breach) logs, triages and risk-assesses data breaches. Breach portal cases count unless they are in one of the three cancelled states. Closed cases are kept even when they have no CFCC review or no case-work record; those fields are simply left blank. Cases are reported by the date they were logged (submitted).

Insider (Insider Threat) covers sabotage, espionage, data theft, negligence and fraud by staff. Test and noise records are excluded, such as descriptions containing "fusion" or "Fusion", "Data Exfiltration - Rule", "Threat - SCB", "[UC]" or "created for test". Cases are reported by the date they were logged; the date of the underlying event is kept separately.

CTPS (Client and Third-Party Security) covers threats involving third parties and client threat intelligence. Incidents count unless cancelled, and are reported by the date they were logged.

DLP (Data Leakage Prevention) stops sensitive data leaving the bank. Escalated DLP cases count when they are resolved and not graded Non-Event. Cases are reported by the date they were escalated.

Two further signals are shown alongside the domains but are not scored as domains.

Proofpoint is shown as two clearly labelled measures. Quarantined emails are the emails Proofpoint moved into the SC-DLP quarantine folder, typically tens a day. Regulation-rule alerts are every email that matched a regulation rule, excluding Undeliverable bounces, typically 10,000 to 30,000 a day; this is the volume used in DLP DEFCON. The two measure different things and should not be added together or compared.

External exposure comes from watchTowr. It shows CVE hunts on internet-facing assets, marked Impacted or No Impact, and vulnerability findings with their CVSS and EPSS scores. Alert R6 fires when an exposure is confirmed or an open finding has a CVSS score of 9 or more.

Common rules. "Ongoing" means not closed, whatever its age. All dates and times are GMT. Each incident is identified by its incident key, which is the domain plus the source incident ID, for example CDC|SIR..., DBR|DBR... or Insider|INT....

Planned domains not yet included: Fusion News (threat bulletins), WRB Fraud and FCSO.

Link these assets: mv_incidents, mv_email_dlp, mv_proofpoint_regulation, mv_exposure_hunts, mv_exposure_findings, silver_unified_incident, ref_exclusions

Owners: Fusion SA team
