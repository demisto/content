Fills the Dataminr CTTI issue fields (live brief, intel agents, predictive intelligence, mitigations, match reasons, media, the entity tables and the malware YARA rules) from the Dataminr CTTI Event Collector commands, and links the entities' TIM indicators to the issue. Each step is independent: a missing input skips that step, and a failure in one is reported in the output while the others still run.

What the script writes:

- **Live Brief**: the brief timestamp, the summary, a rule, and a "View latest in Dataminr CTTI" link.
- **Intel Agents**: grouped under **Cyber Context** and **Physical Context** headings, one "- **Title**: content" bullet per agent, then a "View more context, supporting information, and explore entities in Dataminr CTTI" link.
- **Predictive Intelligence**: CTTI's predictions as a table (title, timeframe, probability, likely next action), sorted by probability (High, Medium, Low).
- **Mitigations**: CTTI's recommended actions (the predictive intelligence summary items), one bullet each.
- **Intel Agents Timestamp**: when CTTI last updated the intel agents.
- **Match Reasons**: one section per matched saved search.
- **Media**: the alert's source media (`dataminrctti-alerts-get alert_id=...`), every item (photo, video, audio) as a link. Not inline images: the XSIAM page blocks images from the CTTI media host.
- **Malware YARA Rules**: the decoded YARA rules of each malware, one code block per rule file.
- **Indicators**: the entities' TIM indicators are linked to the issue in one `associateIndicatorsToAlert` call. An indicator the Event Collector has not created yet (it sends events first) is not linked, and the output notes it; there is no retry. This needs **Create TIM Indicators** on.
- Empty cards show "N/A".

## Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | enhancement |
| Cortex XSIAM Version | 6.10.0 |

## Inputs

| **Argument Name** | **Description** |
| --- | --- |
| event_id | The CTTI event ID of the issue (used for the real-time intelligence). |
| alert_id | The CTTI alert ID of the issue (used for the match reasons and the media). |
| alert_url | The alert's CTTI link (the issue's External Link). Shown at the bottom of the live brief and intel agents. |
| saved_search | The CTTI saved searches that matched the alert (names or UUIDs, as a JSON list or comma list). The match reasons are explained for each of them. |
| vulnerabilities | The CVE IDs on the alert. A list, a JSON list string, or comma separated. |
| threat_actors | The CTTI threat actor entity IDs on the alert. |
| malware | The CTTI malware entity IDs on the alert. |
| ip_addresses | The IP addresses on the alert. |
| urls | The URLs or domains on the alert. |
| asns | The CTTI ASN entity IDs (opaque ids) on the alert. |
| hashes | The file hashes on the alert. |

## Outputs

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| DataminrCTTI.EnrichIssue.fields | Names of the issue fields that were written. | Unknown |
| DataminrCTTI.EnrichIssue.notes | One note per step with its outcome. | Unknown |
