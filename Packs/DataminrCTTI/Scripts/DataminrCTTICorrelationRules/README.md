Lists the example Dataminr CTTI correlation rules and hands out each one as a file to import on the Correlation Rules page, with its setup steps. A content pack cannot ship a correlation rule turned off, so the pack ships the rules this way instead. The script creates nothing on the tenant.

Run it in the **Playground** (Investigation & Response > Automation > Playground) or in any issue's War Room:

- `!DataminrCTTICorrelationRules` lists the three rules, what each one raises an issue for, and what data each one needs.
- `!DataminrCTTICorrelationRules name="Vulnerability Matching Asset Inventory"` returns that rule as a `.json` file, plus its own steps: what to set up first, a query that checks you have its data, how to import it, what to check after the first issue, what is preset and what you can change.
- `!DataminrCTTICorrelationRules name=all` returns all three files.

Import a file on **Threat Management > Detection Rules > Correlations > Import**. The rule arrives **disabled**; enable it once its data is in place.

## Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | Utility |
| Cortex XSIAM Version | 6.10.0 |

## Inputs

| **Argument Name** | **Description** |
| --- | --- |
| name | The rule to get (Monitored Organisation Named in Critical or High Alert, Vulnerability Matching Asset Inventory, Indicator Observed In Telemetry), or all for every rule. Leave empty to list the rules and how to set them up. |

## Outputs

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| File.Name | The rule file name. | String |
| File.EntryID | The War Room entry ID of the rule file. | String |
