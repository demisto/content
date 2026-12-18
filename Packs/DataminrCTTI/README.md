# Dataminr CTTI

Dataminr CTTI brings Dataminr's tailored, real-time threat intelligence into Cortex XSIAM, so the alerts that match your saved searches reach an analyst with the context to act on them.

## What does this pack do?

The **Dataminr CTTI** integration fetches the CTTI alerts that match your saved searches and creates a **Dataminr CTTI Alert** issue for each one, with no correlation rule to create. A playbook trigger then attaches the **Enrich Issue - Dataminr CTTI** playbook to each new issue. The playbook adds the match reasons and the cyber entities behind the alert, and creates their TIM indicators.

### Key Use Cases

- Raise an issue for each CTTI alert that matches your saved searches, at the severity levels you choose.
- Raise a second issue when an alert names an organization you monitor, a CVE on your endpoints, or an IP address seen in your endpoint traffic.
- Read Dataminr's live brief, intel agents, predictive intelligence and mitigations on the issue.
- Create TIM indicators (CVEs, malware, threat actors, IP addresses, URLs, ASNs, hashes) from the entities on each issue, linked to it.

## What you get

| Item | Purpose |
| --- | --- |
| **Dataminr CTTI** integration | Fetches CTTI alerts (a first-fetch backfill, then the live stream). An alert fetched in the last 7 days is not fetched again. Also has the War Room commands, including `ip`, `url`, `file`, `cve` and `dataminrctti-ioc-enrich`. |
| **Dataminr CTTI - Incoming Mapper** and the **Dataminr CTTI Alert** issue type | Fill the issue fields from the alert. With **Include Event Context** on (the default), the live brief, intel agents, predictive intelligence and mitigations are filled when the alert is fetched. |
| **Dataminr CTTI Alert** layout | Incident Info, Alert Data and Cyber Context (the live brief and intel agents, then one table per entity type), plus the other issues of the same CTTI event. |
| **DataminrCTTICorrelationRules** script | Hands out three optional correlation rules as files to import, which match alerts against your own data. |
| **Enrich Issue - Dataminr CTTI** playbook and trigger | Enriches every new Dataminr CTTI Alert issue, one task per enrichment. The trigger is on by default. |
| **Update Live Briefs - Dataminr CTTI** playbook | Copies the newest live brief onto older open issues of the same CTTI event. |

## Before you start

- A CTTI API key, created by a CTTI admin under **Server Configuration > API Keys**. It belongs to that user, so the instance sees that user's saved searches. Each saved search to fetch must have **Public API alerts stream** turned on.
- Use one CTTI API key per instance. CTTI allows about one request per second per key, and the fetch and the enrichment playbook share the instance's key.

## Setup

1. Configure a **Dataminr CTTI** instance: Server URL (ending in `/api`), API Key, Saved Searches, **Alert Severities** (High, Critical and Urgent by default), and **Fetch alerts** on. **Alert type** is `Dataminr CTTI Alert` and the mapper is `Dataminr CTTI - Incoming Mapper`.
2. Issues: each fetched alert becomes an issue. You do not create a rule; Cortex XSIAM lists this as *Dataminr CTTI Alerts (automatically generated)* on **Detection Rules > Correlations**. To choose which levels become issues, see below.
3. On **Automation Rules**, check that the **Enrich Issue - Dataminr CTTI** trigger is enabled (it is by default) with the condition **Type = Dataminr CTTI Alert** OR **Dataminr CTTI Alert ID is not empty**, so issues from the optional correlation rules are enriched too. If it is missing, add it from **View Recommendations**. The integration's README has the full setup steps.

## Choose which severities become issues

**Alert Severities** on the instance picks the CTTI levels that become issues: Low, Moderate, High, Critical and Urgent. High, Critical and Urgent are selected by default. For Critical and Urgent alerts only, untick High; for every level, tick Low and Moderate too. No correlation rule is needed.

- Alerts at other levels are skipped and not fetched again. Adding a level later applies to new alerts only; alerts skipped earlier are not backfilled.
- If CTTI later raises a skipped alert to a selected level, it becomes an issue then.
- Leave the setting empty for every level.

## Matches against your own data

Three more rules match High, Critical and Urgent alerts against data only you have, and raise a **second** Dataminr CTTI Alert issue for a match, next to the alert's own issue. The issue's name starts with what matched, and its description lists the matches. They only see fetched alerts, so keep High, Critical and Urgent selected in **Alert Severities**.

| Rule | Raises an issue when | Needs |
| --- | --- | --- |
| Monitored Organization Named in Alert | The alert names an organization in your list. | A lookup dataset `dataminr_ctti_assets` with one column, `org_name`. You create it. |
| Vulnerability Matching Asset Inventory | A CVE in the alert is on one of your endpoints. | Vulnerability assessment (`va_endpoints`). |
| Indicator Observed In Telemetry | A public IP address in the alert is in your endpoint network events in the same 24 hours. | Cortex agents sending network events (`xdr_data`). |

Run `!DataminrCTTICorrelationRules name="<rule>"` for the file, a query that checks you have the data, and the steps. Each runs every hour over the last 24 hours and copies the alert's Dataminr CTTI fields onto its issue. The organization rule raises one issue per alert; the vulnerability and telemetry rules raise one per alert and endpoint and set the issue's endpoint (24-hour suppression on the alert, and the endpoint). Organization names match without regard to case, punctuation or corporate suffixes such as Inc or Ltd. The telemetry rule skips private and other non-public IP addresses.

## Enrichment

The **Enrich Issue - Dataminr CTTI** trigger starts the playbook on every new Dataminr CTTI Alert issue. Each enrichment is its own task, and runs only when the issue has its data:

- **Match reasons**: why the alert matched each saved search.
- **Refresh the live brief**: when the fetched alert had no live brief yet, reads it from CTTI and writes it if CTTI's copy is newer.
- **Vulnerabilities**, **Malware** (with the YARA rules), **Threat actors** and **IOCs** (IP addresses, URLs, ASNs, hashes): one table each. Every entity is looked up with `dataminrctti-ioc-enrich`, which creates or refreshes its TIM indicator with the instance's reputation, reliability, TLP and tags, and the indicators are linked to the issue.

To skip an enrichment, turn off its task. Each task continues on error: a failure in one does not stop the others, and a War Room note says an enrichment failed.

**Load:** the tasks run side by side for control, not speed. They share the instance's CTTI API key, which CTTI throttles at about one request per second. Overlapping requests are retried with backoff. An issue typically makes 2 to 6 CTTI calls (at most 9).

## Live briefs

CTTI keeps updating an event's live brief. When a newer issue of the same event arrives, **Update Live Briefs - Dataminr CTTI** copies its live brief onto the older open issues of that event. The copied brief keeps the link to the newer alert.

## Notes

- API keys expire (they are JWTs with no refresh). When CTTI rejects the key, fetching stops and the instance health shows the error until a new key is entered.
- **First Fetch Time** sets how far back the first fetch goes. Keep it at 7 days or less: a saved-search change fetches that far back again, and alerts older than 7 days are not remembered, so they would be raised again.
- Indicators use the standard indicator types only.
