Fills one section of the Dataminr CTTI issue fields from the Dataminr CTTI integration's commands. The **Enrich Issue - Dataminr CTTI** playbook runs one task per section, so each section can be turned off on its own, and each section writes only its own fields. A missing input skips the section, and a failure is reported in the output.

The live brief, intel agents, predictive intelligence, mitigations and media are filled when the alert is fetched (the integration's **Include Event Context** setting and the incoming mapper).

| **Section** | **What it writes** |
| --- | --- |
| `match_reasons` | **Match Reasons**: one section per matched saved search (`dataminrctti-match-reasons-get`). |
| `live_brief_refresh` | **Live Brief**, **Intel Agents**, **Predictive Intelligence**, **Mitigations** and **Intel Agents Timestamp** from `dataminrctti-real-time-intelligence-get`, only when CTTI's copy is newer than the issue's. Empty sections show "N/A". |
| `vulnerabilities` | The vulnerabilities table. |
| `malware` | The malware table and **Malware YARA Rules** (the decoded rules, one code block per rule file). |
| `threat_actors` | The threat actors table. |
| `iocs` | The IP address, URL, ASN and hash tables. |

The entity sections look every entity up with `dataminrctti-ioc-enrich`, which also creates or refreshes its TIM indicator, and then link the indicators to the issue in one `associateIndicatorsToAlert` call. Linking is tried up to 3 times, 5 seconds apart, because an indicator created a moment ago may not be in TIM yet; if it still fails, the output notes it.

## Script Data

| **Name** | **Description** |
| --- | --- |
| Script Type | python3 |
| Tags | enhancement |
| Cortex XSIAM Version | 6.10.0 |

## Inputs

| **Argument Name** | **Description** |
| --- | --- |
| section | The fields to fill: match_reasons, live_brief_refresh \(only when CTTI has a newer copy than the issue\), vulnerabilities, malware \(with the YARA rules\), threat_actors, or iocs \(IP addresses, URLs, ASNs and hashes\). |
| event_id | The CTTI event ID of the issue \(used by live_brief_refresh\). |
| alert_id | The CTTI alert ID of the issue \(used by match_reasons\). |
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
