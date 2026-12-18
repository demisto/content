Hands out the optional Dataminr CTTI correlation rules as files to import on the Correlation Rules page, with their setup steps. Every rule reads the Dataminr CTTI integration's alert dataset (`dataminr_ctti_generic_alert_raw`) and raises **Dataminr CTTI Alert** issues. The script creates nothing on the tenant.

| Rule | Raises an issue when | Needs |
| --- | --- | --- |
| Monitored Organization Named in Alert | A High or above alert names an organization in your list. | A lookup dataset `dataminr_ctti_assets` (column `org_name`). |
| Vulnerability Matching Asset Inventory | A CVE in a High or above alert is on one of your endpoints. | Vulnerability assessment (`va_endpoints`). |
| Indicator Observed In Telemetry | A public IP address in a High or above alert is in your endpoint network events. | Network events in `xdr_data`. |

Run it in the **Playground** (Investigation & Response > Automation > Playground) or in any issue's War Room:

- `!DataminrCTTICorrelationRules` lists the rules, what each raises an issue for, and what it needs.
- `!DataminrCTTICorrelationRules name="<rule>"` (or `name=all`) returns the rule as a `.json` file, plus its steps: what to set up first, a query that checks you have the data, how to import it, what to check after the first issue, what is preset and what you can change.

The integration itself creates an issue for each fetched alert; for Critical and Urgent alerts only, use its **Alert Severities** setting instead of a rule. The three rules here run every hour over the last 24 hours and raise a second issue for a match, next to the alert's own. They only see fetched alerts, so keep High, Critical and Urgent selected in **Alert Severities**. Import a file on **Threat Management > Detection Rules > Correlations > Import**. The rule arrives **disabled**; enable it.

## Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | Utility |
| Cortex XSIAM Version | 6.10.0 |

## Inputs

| **Argument Name** | **Description** |
| --- | --- |
| name | The rule to get (Monitored Organization Named in Alert, Vulnerability Matching Asset Inventory, Indicator Observed In Telemetry), or all. Leave empty to list the rules and how to set them up. |

## Outputs

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| File.Name | The rule file name. | String |
| File.EntryID | The War Room entry ID of the rule file. | String |
