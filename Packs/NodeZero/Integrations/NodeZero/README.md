Fetches [NodeZero](https://www.horizon3.ai/nodezero/) weakness series as incidents. A weakness series is one weakness on one asset, tracked across every pentest that finds it, as shown in the NodeZero Remediation Hub. Each series becomes one incident, which is updated when later pentests find the weakness again and reopened if it regresses.

## Configure NodeZero in Cortex

1. Navigate to **Settings** > **Integrations** > **Servers & Services**.
2. Search for NodeZero.
3. Click **Add instance** to create and configure a new integration instance. If your Horizon3.ai Portal isn't `https://portal.horizon3ai.com`, set **Server URL** to the API URL for your region (see **Server URL by region**).

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The NodeZero API server URL. | True |
| API Key | The API Key required to authenticate to the NodeZero service. The key needs read access to weakness series. | True |
| Trust any certificate (not secure) | When selected, certificates are not checked. | False |
| Use system proxy settings | Runs the integration instance using the proxy server (HTTP or HTTPS) that you defined in the server configuration. | False |
| Fetch incidents | When selected, the integration fetches incidents. | False |
| Incident type | The incident type to create for fetched incidents. | False |
| Severities to fetch | The weakness series severities that create incidents: CRITICAL, HIGH, MEDIUM, LOW or INFO. Default is CRITICAL and HIGH. | False |
| Maximum number of incidents per fetch | The most new incidents one fetch creates (1-1000). Default is 200. | False |
| First fetch time | How far back the first fetch reads, by when NodeZero last found the weakness. Default is 7 days. | False |
| Incidents Fetch Interval | How often to fetch new incidents, in minutes. Default is 30. | False |
| Incident Mirroring Direction | Incoming keeps each incident up to date with its weakness series. None stops updates. Default is Incoming. Any other value fails the test and the fetch. Cortex XSOAR only. | False |

4. Click **Test** to validate the URL, the API key and the connection.

### Server URL by region

Set **Server URL** to the NodeZero API URL for the region of the Horizon3.ai Portal that you log in to. If Horizon3.ai gives you a different API URL, enter that URL in **Server URL**.

| **Region** | **Horizon3.ai Portal** | **Server URL** |
| --- | --- | --- |
| US | `https://portal.horizon3ai.com` | `https://api.horizon3ai.com` (default) |
| EU | `https://portal.horizon3ai.eu` | `https://api.horizon3ai.eu` |
| Australia | `https://portal.horizon3ai.au` | `https://api.horizon3ai.au` |
| US FedRAMP High | `https://portal.gov-horizon3ai.com` | `https://api.gateway.gov-horizon3ai.com` |

## Fetch Incidents

Each fetch reads the weakness series that NodeZero found since the previous fetch, in the selected severities, whose status is OPEN or REGRESSED. A series that doesn't have an incident yet gets one. A series never gets a second incident, so later pentests that find the same weakness on the same asset update the existing incident instead (see **Incident Mirroring**).

- A series whose severity rises into the selection, or that becomes selected because you widen the selection, gets an incident on the next fetch if NodeZero last found it no more than a day before the most recent weakness the fetch has read. Otherwise it gets one the next time NodeZero finds it.
- A series whose severity drops below the selection keeps its incident.
- Incidents are never closed automatically.
- A fetch starts no new page of weakness series after two minutes and creates up to **Maximum number of incidents per fetch** incidents; the next fetch continues where it stopped.
- On Cortex XSIAM and the Cortex platform, incidents are created the same way but aren't updated or reopened, because incoming mirroring isn't available there.

| **Weakness series field** | **Incident field** |
| --- | --- |
| Weakness Series ID (SHA-256 of the series' finding_series_uuid, first 32 hex characters) | NodeZero Weakness Series ID |
| finding_series_uuid (the series' path in NodeZero, used to look the series up) | dbotMirrorId |
| Weakness name, vulnerability ID and affected asset, for example "Apache Log4j2 Remote Code Execution (CVE-2021-44228) - dc01" | name |
| First seen | occurred, NodeZero First Seen |
| Severity | severity (CRITICAL=4, HIGH=3, MEDIUM=2, LOW=1, INFO=0.5) |
| Vulnerability ID (CVE or NodeZero ID) | NodeZero Vulnerability ID; a CVE ID also goes to CVE ID |
| Vulnerability description | Details |
| Valid host name of the affected host | Source Hostname |
| IP address of the affected host | Source IP |
| Status (OPEN, REGRESSED, MITIGATED, NO_LONGER_FOUND) | NodeZero Lifecycle Status |
| Number of pentests that found it | NodeZero Pentest Count |
| Last seen | NodeZero Last Seen |
| Score | NodeZero Weakness Score |
| Vulnerability category | NodeZero Weakness Category |
| Whether exploitation was proven, and the proof types | NodeZero Weakness Proven, NodeZero Proof Types |
| Attack paths, downstream impacts | NodeZero Attack Paths Count, NodeZero Impacts Count, NodeZero Critical Impacts Count, NodeZero Downstream Impacts |
| Context score and its description | NodeZero Context Score, NodeZero Context Score Description |
| Mitigations and references (only http and https references are linked; others are left out) | NodeZero Remediation |
| Link to the weakness in NodeZero | NodeZero Portal URL |
| Affected asset and its type | NodeZero Affected Asset, NodeZero Affected Asset Type |
| CISA KEV | NodeZero CISA Known Exploited, NodeZero CISA KEV |
| Known ransomware campaign use | NodeZero Ransomware Use |
| Pentest that most recently found it | NodeZero Operation ID |

The proof, context score, remediation and portal link describe the most recent pentest that found the weakness.

## Incident Mirroring

You can enable incoming mirroring between Cortex XSOAR incidents and NodeZero weakness series (available from Cortex XSOAR version 6.1.0). Mirroring is on by default.

When NodeZero finds the weakness again, the incident's fields are updated: last seen, pentest count, lifecycle status, severity, proof, impacts and remediation. When a series becomes REGRESSED (NodeZero found it again after it was mitigated), the incident is reopened, even if it was closed, and a note is added.

- Updates follow re-detection. A series that becomes MITIGATED or NO_LONGER_FOUND isn't found again, so its incident keeps its last status until NodeZero finds the weakness again. The incident isn't closed.
- If NodeZero can't return the latest weakness detail (proof, remediation, portal link, host name), the lookup is retried once. If it still fails, a fetched incident is created without it, an error is logged naming the weakness series, and mirroring fills it in later. A failed lookup never clears fields the incident already has.
- A field you edit by hand in Cortex XSOAR is no longer updated by mirroring.
- The integration checks NodeZero for found-again weaknesses at most every 15 minutes, so an incident updates within about 15 minutes plus the Cortex XSOAR mirroring interval.
  Each check starts no new page after two minutes and continues on the next mirroring cycle, so on a very large account a check can take several cycles to finish.
- Each check keeps the weakness series it reports in the instance's integration context for 15 minutes, up to 1 MiB, so updating an incident reads only its latest weakness detail from NodeZero. A series that isn't kept is read from NodeZero.
- Weaknesses change only when NodeZero processes a pentest. Each check, and each fetch, first asks NodeZero which pentests it has processed, and reads the weakness series only when a pentest was processed since the last read, and at least once a day. If a processed pentest is ever missed, the daily read picks up its changes, up to a day late. If that question fails, for example because the API key can't read pentests, the weakness series are read anyway.
- A REGRESSED series reopens its incident when NodeZero found it within a day before the incident's last update.
- On Cortex XSOAR versions before 6.6, a re-detection that reaches the NodeZero API after the incident's last update can be missed until NodeZero finds the weakness again.
- Mirroring isn't available on Cortex XSIAM or the Cortex platform.

To configure mirroring:

1. Enable *Fetching incidents* in your instance configuration.
2. In **Incident Mirroring Direction**, select **Incoming** (the default).

Newly fetched incidents are mirrored in the chosen direction. Changing the direction doesn't affect incidents that already exist.

## Upgrading From Version 1

Version 1 created one incident per weakness in each pentest. Version 2 creates one incident per weakness series.

- Incidents created by version 1 are left as they are: they aren't closed, changed or updated. Close them when you're ready; new incidents are created for the weakness series.
- The first version 2 fetch reads the weakness series found in the **First fetch time** window, so weaknesses that already have a version 1 incident get a new series incident.
- **nodezero-get-weaknesses** is deprecated. Use **nodezero-weakness-series-fetch**, which writes to *NodeZero.WeaknessSeries* instead of *NodeZero.Weakness*.
- **NodeZero CISA KEV** is replaced by **NodeZero CISA Known Exploited**. Both are filled for now.
- **Maximum number of incidents per fetch** (version 1: **Maximum number of weaknesses to fetch**) now accepts 1-1000. A larger value saved by version 1 fails the test and the fetch until you change it.
- The default **Incidents Fetch Interval** is now 30 minutes. If an instance configured with version 1 still shows 10080 minutes (7 days), set it to 30 so new weakness series are fetched promptly.
- In incidents created by version 2, **NodeZero Operation ID** is the pentest that most recently found the weakness (version 1: the pentest that found that weakness), **Occurred** is when NodeZero first found it (version 1: when the pentest found that weakness), and **Details** holds the vulnerability description (version 1: empty). The vulnerability ID is in **NodeZero Vulnerability ID**, and a CVE ID is also in **CVE ID** (version 1: **External ID**, which version 2 leaves empty).

## Commands

You can execute these commands from the Cortex XSOAR CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message is displayed in the War Room with the command details.

### nodezero-weakness-series-fetch

***
Returns NodeZero weakness series (the account-wide view of each weakness on an asset across pentests, shown in Remediation Hub) that NodeZero found since a given date. Creates no incidents. Unlike fetch, which takes only OPEN and REGRESSED series, it returns every lifecycle status unless the status argument is given.

#### Base Command

`nodezero-weakness-series-fetch`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| since | Return series that NodeZero found on or after this date (UTC), for example "7 days" or 2026-01-01. Only the date is used, so a time returns the whole day. Defaults to 7 days ago. | Optional |
| severity | The severities to return. Defaults to the severities selected in the instance settings. Possible values are: CRITICAL, HIGH, MEDIUM, LOW, INFO. | Optional |
| status | The lifecycle statuses to return. Defaults to all. Unlike fetch, which takes only OPEN and REGRESSED series, the command returns every status unless this is given. Possible values are: OPEN, REGRESSED, MITIGATED, NO_LONGER_FOUND. | Optional |
| limit | The maximum number of series to return (1-1000). Default is 50. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| NodeZero.WeaknessSeries.WeaknessSeriesId | String | The NodeZero Weakness Series ID: the first 32 hex characters of the SHA-256 of the series' finding_series_uuid. Other NodeZero integrations, such as ServiceNow Vulnerability Response, use the same ID for the same weakness on the same asset. It stays the same across pentests; it changes if NodeZero re-identifies the affected asset. |
| NodeZero.WeaknessSeries.FindingSeriesUuid | String | The NodeZero path the Weakness Series ID is computed from. Incoming mirroring uses it to look the series up. |
| NodeZero.WeaknessSeries.WeaknessSeriesUuid | String | The weakness series UUID in NodeZero. It can change when NodeZero rebuilds the account's weakness history; use WeaknessSeriesId to track a weakness. |
| NodeZero.WeaknessSeries.Name | String | The weakness series name: the weakness and the affected asset. |
| NodeZero.WeaknessSeries.Status | String | The lifecycle status: OPEN, REGRESSED, MITIGATED or NO_LONGER_FOUND. |
| NodeZero.WeaknessSeries.IsOpen | Boolean | Whether the weakness is open (OPEN or REGRESSED). |
| NodeZero.WeaknessSeries.Severity | String | The severity from the most recent pentest: CRITICAL, HIGH, MEDIUM, LOW or INFO. |
| NodeZero.WeaknessSeries.Score | Number | The NodeZero score of the weakness series. |
| NodeZero.WeaknessSeries.VulnId | String | The vulnerability ID: a CVE ID, or a NodeZero ID such as H3-2026-0040. |
| NodeZero.WeaknessSeries.VulnName | String | The vulnerability name. |
| NodeZero.WeaknessSeries.VulnShortName | String | The short vulnerability name. |
| NodeZero.WeaknessSeries.VulnCategory | String | The vulnerability category. |
| NodeZero.WeaknessSeries.FirstSeenAt | Date | When NodeZero first found the weakness (ISO 8601, UTC). |
| NodeZero.WeaknessSeries.LastSeenAt | Date | When NodeZero most recently found the weakness (ISO 8601, UTC). |
| NodeZero.WeaknessSeries.FirstFoundOpId | String | The ID of the pentest that first found the weakness. |
| NodeZero.WeaknessSeries.LastFoundOpId | String | The ID of the pentest that most recently found the weakness. |
| NodeZero.WeaknessSeries.LastPentestedOpId | String | The ID of the most recent pentest that tested the affected asset, whether or not it found the weakness. |
| NodeZero.WeaknessSeries.LastWeaknessUuid | String | The ID of the weakness in the most recent pentest that found it. |
| NodeZero.WeaknessSeries.FoundCount | Number | The number of pentests that found the weakness. |
| NodeZero.WeaknessSeries.AttackPathsCount | Number | The number of attack paths through the weakness. |
| NodeZero.WeaknessSeries.TotalImpactsCount | Number | The number of downstream impacts reachable from the weakness. |
| NodeZero.WeaknessSeries.CriticalImpactsCount | Number | The number of critical downstream impacts reachable from the weakness. |
| NodeZero.WeaknessSeries.CredentialsCount | Number | The number of credentials associated with the weakness. |
| NodeZero.WeaknessSeries.DownstreamImpactTypesAndCounts | String | Each downstream impact type and its count, formatted as Type,count. |
| NodeZero.WeaknessSeries.AffectedAssetName | String | The name of the affected asset. |
| NodeZero.WeaknessSeries.AffectedAssetShortName | String | The short name of the affected asset. |
| NodeZero.WeaknessSeries.AffectedAssetType | String | The type of the affected asset. |
| NodeZero.WeaknessSeries.Ip | String | The IP address of the affected asset. |
| NodeZero.WeaknessSeries.Port | Number | The port of the affected service. |
| NodeZero.WeaknessSeries.Protocol | String | The network protocol of the affected service. |
| NodeZero.WeaknessSeries.TargetIpv4Addresses | String | The IPv4 addresses of the affected asset. |
| NodeZero.WeaknessSeries.TargetIpv6Addresses | String | The IPv6 addresses of the affected asset. |

#### Command example

```!nodezero-weakness-series-fetch since="30 days" severity=CRITICAL,HIGH limit=2```

#### Human Readable Output

>### NodeZero Weakness Series
>
>|Weakness Series Id|Name|Severity|Status|Found Count|Last Seen At|Vuln Id|Affected Asset Name|
>|---|---|---|---|---|---|---|---|
>| 5ca7123704d7f96c018d0eae2958fe89 | CVE-2021-44228 - 10.0.0.5:8080 | CRITICAL | REGRESSED | 4 | 2026-01-15T14:02:22.957Z | CVE-2021-44228 | 10.0.0.5:8080 (http) |

### nodezero-get-weaknesses

***
Deprecated. Use nodezero-weakness-series-fetch instead. Retrieves HIGH and CRITICAL weaknesses discovered by NodeZero pentests, one per pentest.

#### Base Command

`nodezero-get-weaknesses`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| since_date | Fetch weaknesses created on or after this date (ISO 8601, e.g. 2024-01-01T00:00:00). Defaults to 7 days ago. | Optional |
| limit | Maximum number of weaknesses to return (1–1000). Default is 50. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| NodeZero.Weakness.uuid | String | Unique identifier of the weakness. |
| NodeZero.Weakness.created_at | Date | Timestamp when the weakness was first discovered. |
| NodeZero.Weakness.vuln_id | String | Vulnerability identifier (e.g. CVE ID). |
| NodeZero.Weakness.vuln_name | String | Full vulnerability name. |
| NodeZero.Weakness.vuln_short_name | String | Short vulnerability name. |
| NodeZero.Weakness.vuln_category | String | Vulnerability category. |
| NodeZero.Weakness.vuln_cisa_kev | Boolean | Whether the vulnerability is in the CISA Known Exploited Vulnerabilities catalog. |
| NodeZero.Weakness.vuln_known_ransomware_campaign_use | Boolean | Whether the vulnerability is known to be used in ransomware campaigns. |
| NodeZero.Weakness.ip | String | IP address of the affected asset. |
| NodeZero.Weakness.has_proof | Boolean | Whether NodeZero has proof of exploitability. |
| NodeZero.Weakness.score | Number | Weakness severity score. |
| NodeZero.Weakness.severity | String | Weakness severity level (HIGH or CRITICAL). |
| NodeZero.Weakness.affected_asset_uuid | String | UUID of the affected asset. |
| NodeZero.Weakness.affected_asset_display_name | String | Display name of the affected asset. |
| NodeZero.Weakness.attack_paths_count | Number | Number of attack paths through this weakness. |
| NodeZero.Weakness.op_id | String | ID of the pentest operation that discovered this weakness. |

## Known Limitations

- The Weakness Series ID stays the same across pentests, but changes if NodeZero re-identifies the affected asset. The weakness then gets a new incident. For some weaknesses, including web application, cloud, directory and domain findings, it can also change when NodeZero rebuilds the account's weakness history.
- The NodeZero API has no status-change time, so a move to MITIGATED or NO_LONGER_FOUND doesn't reach the incident. The incident keeps its last status until NodeZero finds the weakness again.
- The integration remembers every series it has created an incident for, about 20 bytes each, so its fetch state grows with the number of weakness series in the account. An error is logged when it passes 1 MB (about 50,000 series).

## Troubleshooting

If you encounter authentication errors, verify that:

1. The API Key is correct, has not expired, and has read access to weakness series.
2. The Server URL is the one for your region (see **Server URL by region**) and is accessible from the Cortex XSOAR server.
3. SSL certificates are valid (or "Trust any certificate" is enabled for testing).

Error messages include a request ID. Give it to Horizon3.ai support to trace the request.
