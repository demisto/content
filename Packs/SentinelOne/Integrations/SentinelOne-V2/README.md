Use the SentinelOne integration to send requests to your management server and get responses with data pulled from agents or from the management database.
This integration was integrated and tested with versions 2.0 and 2.1 of SentinelOne V2

Some changes have been made that might affect your existing content.
If you are upgrading from a previous version of this integration, see [Breaking Changes](#breaking-changes-from-the-previous-version-of-this-integration-sentinelone-v2).

## Configure SentinelOne v2 in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL (e.g., <https://usea1.sentinelone.net>) |  | True |
| API Token |  | False |
| API Version |  | True |
| Fetch incidents |  | False |
| Incident type |  | False |
| Fetch incidents from type |  | False |
| Fetch incidents from UAM Alert type | The UAM alert view types to fetch. 'ALL' cannot be combined with other view types. Each selected view type keeps its own fetch position, and the fetch limit applies to each selected view type separately. If you deselect a view type and select it again later, it continues from its saved position, and alerts created in between are fetched gradually, up to the fetch limit per cycle. A view type with no saved position of its own, such as one fetched only through 'ALL' and added after you already switched away from 'ALL', starts from the first fetch time, which can repeat or miss alerts. When you switch between 'ALL' and specific view types, fetching continues from where it stopped. 'ALL' starts from the oldest saved position of the other view types, and switching from 'ALL' moves the saved positions of the other view types up to the 'ALL' position. If you upgraded from a version where this was a single selection, your previous value is still active but may appear empty here. Select it again before saving, otherwise UAM alerts are no longer fetched. Resetting the last run restarts every selected view type from the first fetch time. | False |
| UAM Alert Severity | The UAM alert severities to fetch. Supported values: Critical, High, Medium, Low, Info. Leave empty to fetch UAM alerts of all severities. | False |
| First fetch timestamp (&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days, 3 months, 1 year) |  | False |
| Minimum risk score for importing incidents (0-10), where 0 is low risk and 10 is high risk. Relevant for API version 2.0. |  | False |
| Defines Alert severity to fetch. Supported values: Low, Medium, High, Critical. |  | False |
| Define which Alerts should be fetched. |  | False |
| Define which Threats should be fetched. |  | False |
| Fetch limit: The maximum number of threats or alerts to fetch (for UAM alerts, per selected view type) | The maximum number of threats or alerts to fetch in each fetch cycle. For UAM alerts the limit applies to each selected view type separately, so the maximum per cycle is the limit multiplied by the number of selected view types. | False |
| Site IDs | Comma-separated list of site IDs to fetch incidents for. Leave blank to fetch all sites. | False |
| Block Site IDs | Comma-separated list of site IDs for where hashes should be blocked. If left blank all hashes will be blocked globally. If filled out with site ids all hashes will be no longer be blocked globally, they will now be blocked in the scope of those sites. | False |
| Trust any certificate (not secure) |  | False |
| Use system proxy settings |  | False |
| Incidents Fetch Interval |  | False |
| Incident Mirroring Direction | Choose the direction to mirror the incident: Incoming \(from SentinelOne to Cortex XSOAR\), Outgoing \(from Cortex XSOAR to SentinelOne\), or Incoming and Outgoing \(from/to Cortex XSOAR and SentinelOne\). Cortex XSOAR only parameter. | False |
| Close Mirrored XSOAR Incident | When selected, closing the SentinelOne ticket is mirrored in Cortex XSOAR. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### sentinelone-list-agents

***
Returns all agents that match the specified criteria.

#### Base Command

`sentinelone-list-agents`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| computer_name | The computer name by which to filter the results. It can match a partial computer name value (substring). | Optional |
| scan_status | A comma-separated list of scan statuses by which to filter the results, for example: "started,aborted". Possible values are: started, none, finished, aborted. | Optional |
| os_type | Included operating system types, for example: "windows". Possible values are: windows, windows_legacy, macos, linux. | Optional |
| created_at | Endpoint creation timestamp, for example: "2018-02-27T04:49:26.257525Z". | Optional |
| min_active_threats | Minimum number of threats per agent. | Optional |
| limit | The maximum number of agents to return. Default is 10. | Optional |
| params | Query params field=value pairs delimited by comma (e.g., activeThreats=3,gatewayIp=1.2.3.4). Query params are AND'd. | Optional |
| columns | A comma-separated list of additionals fields to display. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agents.NetworkStatus | string | The agent network status. |
| SentinelOne.Agents.ID | string | The agent ID. |
| SentinelOne.Agents.AgentVersion | string | The agent software version. |
| SentinelOne.Agents.IsDecommissioned | boolean | Whether the agent is decommissioned. |
| SentinelOne.Agents.IsActive | boolean | Whether the agent is active. |
| SentinelOne.Agents.LastActiveDate | date | When was the agent last active. |
| SentinelOne.Agents.RegisteredAt | date | The registration date of the agent. |
| SentinelOne.Agents.ExternalIP | string | The agent IP address. |
| SentinelOne.Agents.ThreatCount | number | Number of active threats. |
| SentinelOne.Agents.EncryptedApplications | boolean | Whether disk encryption is enabled. |
| SentinelOne.Agents.OSName | string | Name of operating system. |
| SentinelOne.Agents.ComputerName | string | Name of agent computer. |
| SentinelOne.Agents.MachineType | string | Machine type. |
| SentinelOne.Agents.Domain | string | Domain name of the agent. |
| SentinelOne.Agents.CreatedAt | date | Creation time of the agent. |
| SentinelOne.Agents.SiteName | string | Site name associated with the agent. |
| SentinelOne.Agents.Tags | unknown | Tags associated with the agent. |

### sentinelone-create-white-list-item

***
Creates an exclusion item that matches the specified input filter.

#### Base Command

`sentinelone-create-white-list-item`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| exclusion_type | Exclusion item type. Possible values are: file_type, path, white_hash, certificate, browser. | Required |
| exclusion_value | Value of the exclusion item for the exclusion list. | Required |
| os_type | Operating system type. Required for hash exclusions. Possible values are: windows, windows_legacy, macos, linux. | Required |
| description | Description for adding the exclusion item. | Optional |
| exclusion_mode | Exclusion mode (path exclusion only). Possible values are: suppress, disable_in_process_monitor_deep, disable_in_process_monitor, disable_all_monitors, disable_all_monitors_deep. | Optional |
| path_exclusion_type | Excluded path for a path exclusion list. | Optional |
| group_ids | A comma-separated list of group IDs by which to filter. | Optional |
| site_ids | A comma-separated list of site IDs by which to filter. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Exclusions.ID | string | The entity ID on the allow list. |
| SentinelOne.Exclusions.Type | string | The item type on the allow list. |
| SentinelOne.Exclusions.CreatedAt | date | Time when the allow list item was created. |

### sentinelone-get-white-list

***
Lists all exclusion items that match the specified input filter.

#### Base Command

`sentinelone-get-white-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| item_ids | List of IDs by which to filter, for example: "225494730938493804,225494730938493915". | Optional |
| os_types | A comma-separated list of operating system types by which to filter, for example: "windows, linux". Possible values are: windows, windows_legacy, macos, linux. | Optional |
| exclusion_type | Exclusion type. Possible values are: file_type, path, white_hash, certificate, browser. | Optional |
| limit | The maximum number of items to return. Default is 10. | Optional |
| include_parent | Whether to include parent information of each item. Default value is false. Default is false. | Optional |
| include_children | Whether to include children information of each item. Default value is false. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Exclusions.ID | string | The exclusion item ID. |
| SentinelOne.Exclusions.Type | string | The exclusion item type. |
| SentinelOne.Exclusions.CreatedAt | date | Timestamp when the exclusion item was added. |
| SentinelOne.Exclusions.Value | string | Value of the exclusion item. |
| SentinelOne.Exclusions.Source | string | Source of the exclusion item. |
| SentinelOne.Exclusions.UserID | string | User ID of the user qho added the exclusion item. |
| SentinelOne.Exclusions.UpdatedAt | date | Timestamp when the exclusion item was updated. |
| SentinelOne.Exclusions.OsType | string | Operating system type of the exclusion item. |
| SentinelOne.Exclusions.UserName | string | User name of the user who added the exclusion item. |
| SentinelOne.Exclusions.Mode | string | A comma-separated list of modes by which to filter \(path exclusions only\), for example: "suppress". |

### sentinelone-get-hash

***
Gets the file reputation verdict by a SHA1 hash.

#### Base Command

`sentinelone-get-hash`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| hash | The content hash. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Hash.Rank | Number | The hash reputation \(1-10\). |
| SentinelOne.Hash.Verdict | String | The hash reputation verdict. |
| SentinelOne.Hash.Hash | String | The content hash. |

### sentinelone-get-threats

***
Returns threats according to the specified filters.

#### Base Command

`sentinelone-get-threats`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| content_hash | A comma-separated list of content hashes of the threat. | Optional |
| mitigation_status | A comma-separated list of mitigation statuses. Possible values are: mitigated, active, blocked, suspicious, pending, suspicious_resolved. | Optional |
| created_before | Searches for threats created before this timestamp, for example: "2018-02-27T04:49:26.257525Z", "10 days", "5 months", "2 hours". | Optional |
| created_after | Searches for threats created after this timestamp, for example: "2018-02-27T04:49:26.257525Z", "10 days", "5 months", "2 hours". | Optional |
| created_until | Searches for threats created on or before this timestamp, for example: "2018-02-27T04:49:26.257525Z", "10 days", "5 months", "2 hours". | Optional |
| created_from | Search for threats created on or after this timestamp, for example: "2018-02-27T04:49:26.257525Z", "10 days", "5 months", "2 hours". | Optional |
| resolved | Whether to only return resolved threats. Possible values are: false, true. Default is false. | Optional |
| display_name | Threat display name. For API version 2.0 it can be a partial display name, doesn't have to be an exact match. | Optional |
| limit | The maximum number of threats to return. Default is 20. | Optional |
| query | Full free-text search for fields. Can be "content_hash", "file_display_name", "file_path", "computer_name", or "uuid". | Optional |
| threat_ids | A comma-separated list of threat IDs, for example: "225494730938493804,225494730938493915". | Optional |
| classifications | A comma-separated list of threat classifications to search, for example: "Malware", "Network", "Benign". Possible values are: Engine, Static, Cloud, Behavioral. | Optional |
| rank | Risk level threshold to retrieve (1-10). Relevant for API version 2.0 only. | Optional |
| site_ids | A comma-separated list of site IDs to search for threats, for example: "225494730938493804,225494730938493915". | Optional |
| incident_statuses | Incident status. Example: "IN_PROGRESS, UNRESOLVED". | Optional |
| include_resolved_param | Whether to include the resolved parameter in the query. Possible values are: false, true. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.AgentComputerName | String | The agent computer name. |
| SentinelOne.Threat.CreatedDate | Date | The threat creation date. |
| SentinelOne.Threat.SiteID | String | The site ID. |
| SentinelOne.Threat.Classification | string | The threat classification. |
| SentinelOne.Threat.ClassificationSource | string | Source of the threat classification. |
| SentinelOne.Threat.ConfidenceLevel | string | SentinelOne threat confidence level. |
| SentinelOne.Threat.FileSha256 | string | SHA256 hash of the file content. |
| SentinelOne.Threat.MitigationStatus | String | The agent mitigation status. |
| SentinelOne.Threat.AgentID | String | The threat agent ID. |
| SentinelOne.Threat.Rank | Number | The number representing the cloud reputation \(1-10\). |
| SentinelOne.Threat.MarkedAsBenign | Boolean | Whether the threat is marked as benign. Relevant for version 2.0 only. |

### sentinelone-threat-summary

***
Returns a dashboard threat summary. Can only be used with API V2.1.

#### Base Command

`sentinelone-threat-summary`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| group_ids | A comma-separated list of group IDs by which to filter, for example: "225494730938493804,225494730938493915". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.NotResolved | Number | Number of unresolved threats in the system. |
| SentinelOne.Threat.SuspiciousNotMitigatedNotResolved | Number | Number of unmitigated suspicious threats in the system. |
| SentinelOne.Threat.SuspiciousNotResolved | Number | Number of unresolved suspicious threats in the system. |
| SentinelOne.Threat.Resolved | Number | Number of resolved threats in the system. |
| SentinelOne.Threat.InProgress | Number | Number of active threats in the system. |
| SentinelOne.Threat.Total | Number | Total number of threats in the system. |
| SentinelOne.Threat.NotMitigated | Number | Number of unmitigated threats in the system. |
| SentinelOne.Threat.MaliciousNotResolved | Number | Number of unresolved malicious threats in the system. |
| SentinelOne.Threat.NotMitigatedNotResolved | Number | Number of unmitigated and unresolved threats in the system. |

### sentinelone-mark-as-threat

***
Marks suspicious threats as threats. Can only be used with API V2.0.

#### Base Command

`sentinelone-mark-as-threat`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_ids | A comma-separated list of threat IDs. | Optional |
| target_scope | Scope to use for exclusions. Possible values are: site, tenant. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.MarkedAsThreat | Boolean | Whether the suspicious threat was successfully marked as a threat. |

### sentinelone-mitigate-threat

***
Applies a mitigation action to a group of threats that match the specified input filter.

#### Base Command

`sentinelone-mitigate-threat`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| action | Mitigation action. Possible values are: kill, quarantine, un-quarantine, remediate, rollback-remediation. | Required |
| threat_ids | A comma-separated list of threat IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.Mitigated | Boolean | Whether the threat was successfully mitigated. |
| SentinelOne.Threat.Mitigation.Action | String | The mitigation action performed. |

### sentinelone-resolve-threat

***
Resolves threats using the threat ID. Can only be used with API V2.0.

#### Base Command

`sentinelone-resolve-threat`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_ids | A comma-separated list of threat IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.Resolved | Boolean | Whether the threat was successfully resolved. |

### sentinelone-get-agent

***
Returns the details of an agent according to the agent ID.

#### Base Command

`sentinelone-get-agent`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_id | A comma-separated string of agent IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.NetworkStatus | string | The agent network status. |
| SentinelOne.Agent.ID | string | The agent ID. |
| SentinelOne.Agent.AgentVersion | string | The agent software version. |
| SentinelOne.Agent.IsDecommissioned | boolean | Whether the agent is decommissioned. |
| SentinelOne.Agent.IsActive | boolean | Whether the agent is active. |
| SentinelOne.Agent.LastActiveDate | date | When was the agent last active. |
| SentinelOne.Agent.RegisteredAt | date | The registration date of the agent. |
| SentinelOne.Agent.ExternalIP | string | The agent IP address. |
| SentinelOne.Agent.ThreatCount | number | Number of active threats. |
| SentinelOne.Agent.EncryptedApplications | boolean | Whether disk encryption is enabled. |
| SentinelOne.Agent.OSName | string | Name of the operating system. |
| SentinelOne.Agent.ComputerName | string | Name of the agent computer. |
| SentinelOne.Agent.MachineType | string | Machine type. |
| SentinelOne.Agent.Domain | string | Domain name of the agent. |
| SentinelOne.Agent.CreatedAt | date | Agent creation time. |
| SentinelOne.Agent.SiteName | string | Site name associated with the agent. |

### sentinelone-get-sites

***
Returns all sites that match the specified criteria.

#### Base Command

`sentinelone-get-sites`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| updated_at | Timestamp of the last update, for example: "2018-02-27T04:49:26.257525Z". | Optional |
| query | Full-text search for fields: name, account_name. | Optional |
| site_type | Site type. Possible values are: Trial, Paid, POC, DEV, NFR. | Optional |
| features | Returns sites that support the specified features. Possible values are: firewall-control, device-control, ioc. | Optional |
| state | Site state. Possible values are: active, deleted, expired. | Optional |
| suite | The suite of product features active for this site. Possible values are: Core, Complete. | Optional |
| admin_only | Sites for which the user has admin privileges. Possible values are: true, false. | Optional |
| account_id | Account ID, for example: "225494730938493804". | Optional |
| site_name | Site name, for example: "My Site". | Optional |
| created_at | Timestamp of the site creation, for example: "2018-02-27T04:49:26.257525Z". | Optional |
| limit | Maximum number of results to return. Default is 50. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Site.Creator | string | The site creator name. |
| SentinelOne.Site.Name | string | The site name. |
| SentinelOne.Site.Type | string | The site type. |
| SentinelOne.Site.AccountName | string | The site account name. |
| SentinelOne.Site.State | string | The site state. |
| SentinelOne.Site.HealthStatus | boolean | The health status of the site. |
| SentinelOne.Site.Suite | string | The suite to which the site belongs. |
| SentinelOne.Site.ActiveLicenses | number | Number of active licenses for the site. |
| SentinelOne.Site.ID | string | ID of the site. |
| SentinelOne.Site.TotalLicenses | number | Number of total licenses for the site. |
| SentinelOne.Site.CreatedAt | date | Timestamp when the site was created. |
| SentinelOne.Site.Expiration | string | Timestamp when the site will expire. |
| SentinelOne.Site.UnlimitedLicenses | boolean | Whether the site has unlimited licenses. |

### sentinelone-get-site

***
Returns information about the site, according to the site ID.

#### Base Command

`sentinelone-get-site`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| site_id | ID of the site. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Site.Creator | string | The site creator name. |
| SentinelOne.Site.Name | string | The site name. |
| SentinelOne.Site.Type | string | The site type. |
| SentinelOne.Site.AccountName | string | The site account name. |
| SentinelOne.Site.State | string | The site state. |
| SentinelOne.Site.HealthStatus | boolean | The health status of the site. |
| SentinelOne.Site.Suite | string | The suite to which the site belongs. |
| SentinelOne.Site.ActiveLicenses | number | Number of active licenses for the site. |
| SentinelOne.Site.ID | string | ID of the site. |
| SentinelOne.Site.TotalLicenses | number | Number of total licenses for the site. |
| SentinelOne.Site.CreatedAt | date | Timestamp when the site was created. |
| SentinelOne.Site.Expiration | string | Timestamp when the site will expire. |
| SentinelOne.Site.UnlimitedLicenses | boolean | Whether the site has unlimited licenses. |
| SentinelOne.Site.AccountID | string | Site account ID. |
| SentinelOne.Site.IsDefault | boolean | Whether the site is the default site. |

### sentinelone-reactivate-site

***
Reactivates an expired site.

#### Base Command

`sentinelone-reactivate-site`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| site_id | Site ID. For example: "225494730938493804". | Required |
| unlimited | If false, an expiration should be supplied. | Optional |
| expiration | Expiration date in case unlimited is false, for example, "2019-08-03T04:49:26.257525Z". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Site.ID | string | Site ID. |
| SentinelOne.Site.Reactivated | boolean | Whether the site was reactivated. |

### sentinelone-get-activities

***
Returns a list of activities.

#### Base Command

`sentinelone-get-activities`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| created_after | Return activities created after this timestamp, for example: "2018-02-27T04:49:26.257525Z". | Optional |
| user_emails | Email address of the user who invoked the activity (if applicable). | Optional |
| group_ids | List of group IDs by which to filter, for example: "225494730938493804,225494730938493915". | Optional |
| created_until | Return activities created on or before this timestamp, for example: "2018-02-27T04:49:26.257525Z". | Optional |
| include_hidden | Include internal activities hidden from display. Possible values are: true, false. | Optional |
| activities_ids | A comma-separated list of activity IDs by which to filter, for example: "225494730938493804,225494730938493915". | Optional |
| created_before | Return activities created before this timestamp, for example: "2018-02-27T04:49:26.257525Z". | Optional |
| threats_ids | A comma-separated list of threat IDs for which to return activities, for example: "225494730938493804,225494730938493915". | Optional |
| activity_types | A comma-separated list of activity codes to return, for example: "52,53,71,72". | Optional |
| user_ids | A comma-separated list of user IDs for users that invoked the activity (if applicable), for example: "225494730938493804,225494730938493915". | Optional |
| created_from | Return activities created on or after this timestamp, for example: "2018-02-27T04:49:26.257525Z". | Optional |
| created_between | Return activities created within this range (inclusive), for example: "1514978764288-1514978999999". | Optional |
| agent_ids | Return activities related to specified agents. For example: "225494730938493804,225494730938493915". | Optional |
| limit | Maximum number of items to return (1-100). | Optional |
| sort_by | Field to sort results by. Possible values are: activityType, createdAt, id. | Optional |
| sort_order | Order to sort by. Possible values are: asc, desc. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Activity.AgentID | String | Related agent \(if applicable\). |
| SentinelOne.Activity.AgentUpdatedVersion | String | Agent's new version \(if applicable\). |
| SentinelOne.Activity.SiteID | String | Related site \(if applicable\). |
| SentinelOne.Activity.UserID | String | The user who invoked the activity \(if applicable\). |
| SentinelOne.Activity.SecondaryDescription | String | Secondary description. |
| SentinelOne.Activity.OsFamily | String | Agent's operating system type \(if applicable\). Can be "linux", "macos", "windows", or "windows_legacy". |
| SentinelOne.Activity.ActivityType | Number | Activity type. |
| SentinelOne.Activity.data.SiteID | String | The site ID. |
| SentinelOne.Activity.data.SiteName | String | The site name. |
| SentinelOne.Activity.data.username | String | The name of the site creator. |
| SentinelOne.Activity.Hash | String | Threat file hash \(if applicable\). |
| SentinelOne.Activity.UpdatedAt | Date | Activity last updated time \(UTC\). |
| SentinelOne.Activity.Comments | String | Comments for the activity. |
| SentinelOne.Activity.ThreatID | String | Related threat \(if applicable\). |
| SentinelOne.Activity.PrimaryDescription | String | Primary description for the activity. |
| SentinelOne.Activity.GroupID | String | Related group \(if applicable\). |
| SentinelOne.Activity.ID | String | Activity ID. |
| SentinelOne.Activity.CreatedAt | Date | Activity creation time \(UTC\). |
| SentinelOne.Activity.Description | String | Extra activity information. |

### sentinelone-get-groups

***
Returns data for the specified group.

#### Base Command

`sentinelone-get-groups`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| group_type | Group type, for example: "static". | Optional |
| group_ids | A comma-separated list of group IDs by which to filter, for example: "225494730938493804,225494730938493915". | Optional |
| group_id | Group ID by which to filter, for example: "225494730938493804". | Optional |
| is_default | Whether this is the default group. Possible values are: true, false. | Optional |
| name | The name of the group. | Optional |
| query | Free-text search. | Optional |
| rank | The priority of a dynamic group over others, for example, "1", which is the highest priority. | Optional |
| limit | Maximum number of items to return (1-200). | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Group.siteId | String | The ID of the site of which this group is a member. |
| SentinelOne.Group.filterName | String | If the group is dynamic, the name of the filter which is used to associate agents. |
| SentinelOne.Group.creatorId | String | The ID of the user who created the group. |
| SentinelOne.Group.name | String | The name of the group. |
| SentinelOne.Group.creator | String | The user who created the group. |
| SentinelOne.Group.rank | Number | The rank, which sets the priority of a dynamic group over others. |
| SentinelOne.Group.updatedAt | Date | Timestamp of the last update. |
| SentinelOne.Group.totalAgents | Number | Number of agents in the group. |
| SentinelOne.Group.filterId | String | If the group is dynamic, the group ID of the filter that is used to associate agents. |
| SentinelOne.Group.isDefault | Boolean | Whether the groups is the default group of the site. |
| SentinelOne.Group.inherits | Boolean | Whether the policy is inherited from a site. "False" if the group has its own edited policy. |
| SentinelOne.Group.type | String | Group type. Can be static or dynamic |
| SentinelOne.Group.id | String | The ID of the group. |
| SentinelOne.Group.createdAt | Date | Timestamp of group creation. |

### sentinelone-move-agent

***
Moves agents to a new group.

#### Base Command

`sentinelone-move-agent`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| group_id | The ID of the group to move the agent to. | Required |
| agents_ids | Agents IDs. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.AgentsMoved | Number | The number of agents that were moved to another group. |

### sentinelone-delete-group

***
Deletes a group, by the group ID.

#### Base Command

`sentinelone-delete-group`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| group_id | The ID of the group to delete. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.DeleteGroup.Success | String | The status of the command. |

### sentinelone-connect-agent

***
Connects agents to the network.

#### Base Command

`sentinelone-connect-agent`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_id | A comma-separated list of agent IDs to connect to the network. Run the list-agents command to get a list of agent IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.AgentsAffected | Number | The number of affected agents. |
| SentinelOne.Agent.NetworkStatus | String | Agent network status. |
| SentinelOne.Agent.ID | String | Input agents' IDs. |

### sentinelone-disconnect-agent

***
Disconnects agents from the network.

#### Base Command

`sentinelone-disconnect-agent`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_id | A comma-separated list of agent IDs to disconnect from the network. Run the list-agents command to get a list of agent IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.NetworkStatus | String | Agent network status. |
| SentinelOne.Agent.ID | String | Input agents' IDs. |

### sentinelone-broadcast-message

***
Broadcasts a message to all agents that match the input filters.

#### Base Command

`sentinelone-broadcast-message`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| message | The message to broadcast to agents. | Required |
| active_agent | Whether to only include active agents. Default is "false". Possible values are: true, false. | Optional |
| group_id | A comma-separated list of group IDs by which to filter the results. | Optional |
| agent_id | A comma-separated list of agent IDs by which to filter the results. | Optional |
| domain | A comma-separated of included network domains. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.BroadcastMessage.Affected | String | Number of affected endpoints. |

### sentinelone-get-events

***
Returns all Deep Visibility events that match the query.

#### Base Command

`sentinelone-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| limit | Maximum number of items to return (1-100). Default is 50. | Optional |
| query_id | QueryId obtained when creating a query in the sentinelone-create-query command. Example: "q1xx2xx3". | Required |
| cursor | Cursor pointer to get next page of results from query. | Optional |
| columns | A comma-separated list of additionals fields to display. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Event.ProcessUID | String | Process unique identifier. |
| SentinelOne.Event.SHA256 | String | SHA256 hash of the file. |
| SentinelOne.Event.AgentOS | String | Operating system type. Can be "windows", "linux", "macos", or "windows_legac". |
| SentinelOne.Event.ProcessID | Number | The process ID. |
| SentinelOne.Event.User | String | User assigned to the event. |
| SentinelOne.Event.Time | Date | Process start time. |
| SentinelOne.Event.Endpoint | String | The agent name. |
| SentinelOne.Event.SiteName | String | Site name. |
| SentinelOne.Event.EventType | String | Event type. Can be "events", "file", "ip", "url", "dns", "process", "registry", "scheduled_task", or "logins". |
| SentinelOne.Event.ProcessName | String | The name of the process. |
| SentinelOne.Event.MD5 | String | MD5 hash of the file. |
| SentinelOne.Event.SourceIP | String | The source ip. |
| SentinelOne.Event.SourcePort | String | The source port. |
| SentinelOne.Event.DestinationIP | String | The destination IP. |
| SentinelOne.Event.DestinationPort | String | The destination port. |
| SentinelOne.Event.SourceProcessUser | String | The source process user. |
| SentinelOne.Event.SourceProcessCommandLine | String | The source process command line. |
| SentinelOne.Event.DNSRequest | String | The DNS Request. |
| SentinelOne.Event.FileFullName | String | The file full name. |
| SentinelOne.Event.EventTime | String | The event time. |
| Event.ID | String | Event process ID. |
| Event.Name | String | Event name. |
| Event.Type | String | Event type. |
| SentinelOne.Cursor.Event | String | cursor to recieve next page |

### sentinelone-create-query

***
Runs a Deep Visibility query and returns the queryId. You can use the queryId for all other commands, such as the sentinelone-get-events command.

#### Base Command

`sentinelone-create-query`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query | The query string for which to return events. | Required |
| from_date | Query start date, for example, "2019-08-03T04:49:26.257525Z". Limited to 93 days ago. | Required |
| to_date | Query end date, for example, "2019-08-03T04:49:26.257525Z". | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Query.FromDate | Date | Query start date. |
| SentinelOne.Query.Query | String | The search query string. |
| SentinelOne.Query.QueryID | String | The query ID. |
| SentinelOne.Query.ToDate | Date | Query end date. |

### sentinelone-get-processes

***
Returns a list of Deep Visibility events from query by event type - process.

#### Base Command

`sentinelone-get-processes`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query_id | The queryId that is returned when creating a query under Create Query. Example: "q1xx2xx3". Get the query_id from the "get-query-id" command. | Required |
| limit | Maximum number of items to return (1-100). Default is 50. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Event.ParentProcessID | Number | Parent process ID. |
| SentinelOne.Event.ProcessUID | String | The process unique identifier. |
| SentinelOne.Event.SHA1 | String | SHA1 hash of the process image. |
| SentinelOne.Event.SubsystemType | String | Process sub-system. |
| SentinelOne.Event.ParentProcessStartTime | Date | The parent process start time. |
| SentinelOne.Event.ProcessID | Number | The process ID. |
| SentinelOne.Event.ParentProcessUID | String | Parent process unique identifier. |
| SentinelOne.Event.User | String | User assigned to the event. |
| SentinelOne.Event.Time | Date | Start time of the process. |
| SentinelOne.Event.ParentProcessName | String | Parent process name. |
| SentinelOne.Event.SiteName | String | Site name. |
| SentinelOne.Event.EventType | String | The event type. |
| SentinelOne.Event.Endpoint | String | The agent name \(endpoint\). |
| SentinelOne.Event.IntegrityLevel | String | Process integrity level. |
| SentinelOne.Event.CMD | String | Process CMD. |
| SentinelOne.Event.ProcessName | String | Process name. |
| SentinelOne.Event.ProcessDisplayName | String | Process display name. |

### sentinelone-shutdown-agent

***
Sends a shutdown command to all agents that match the input filter.

#### Base Command

`sentinelone-shutdown-agent`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query | A free-text search term that will match applicable attributes (sub-string match). Note: A device's physical addresses will only be matched if they start with the search term (not if they contain the search term). | Optional |
| agent_id | A comma-separated list of agents IDs to shutdown. | Optional |
| group_id | The ID of the network group. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.ID | String | The ID of the agent that was shutdown. |

### sentinelone-uninstall-agent

***
Sends an uninstall command to all agents that match the input filter.

#### Base Command

`sentinelone-uninstall-agent`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query | A free-text search term that will match applicable attributes (sub-string match). Note: A device's physical addresses will only be matched if they start with the search term (not if they contain the search term). | Optional |
| agent_id | A comma-separated list of agents IDs to shutdown. | Optional |
| group_id | The ID of the network group. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.uninstall.Affected | String | Number of affected agents. |

### sentinelone-update-threats-verdict

***
Updates the analyst verdict to a group of threats that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-update-threats-verdict`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| verdict | Analyst verdict action. Possible values are: undefined, true_positive, false_positive, suspicious. | Required |
| threat_ids | A comma-separated list of threat IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.Updated | Boolean | Whether the threat was successfully updated in the analyst verdict. |
| SentinelOne.Threat.Update.Action | String | Name of the analyst verdict action performed on the threats. |

### sentinelone-update-alerts-verdict

***
Updates the analyst verdict to a group of alerts that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-update-alerts-verdict`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| verdict | Analyst verdict action. Possible values are: undefined, true_positive, false_positive, suspicious. | Required |
| alert_ids | A comma-separated list of alert IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Alert.ID | String | The alert ID. |
| SentinelOne.Alert.Updated | Boolean | Whether the alert was successfully updated in the analyst verdict. |
| SentinelOne.Alert.Update.Action | String | Name of the analyst verdict action performed on the alerts. |

### sentinelone-create-star-rule

***
Creates a custom STAR rule. Relevant for API version 2.1.

#### Base Command

`sentinelone-create-star-rule`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| name | The name of the STAR rule. | Required |
| rule_severity | The rule severity. Possible values are: Low, Medium, High, Critical. | Required |
| expiration_mode | Type of expiration mode. Possible values are: Permanent, Temporary. | Required |
| query_type | Type of the query. For now it's "events". Possible values are: events, processes. | Required |
| query | The query string for which to return events. | Required |
| description | The description of the STAR rule. | Optional |
| expiration_date | If expiration mode is "Temporary" then it should be supplied, for example, "2019-08-03T04:49:26.257525Z" . | Optional |
| site_ids | A comma-separated list of site IDs. | Optional |
| group_ids | A comma-separated list of Group IDs. | Optional |
| account_ids | A comma-separated list of Account IDs. | Optional |
| network_quarantine | Whether to enable the network quarantine of the STAR rule. Possible values are: true, false. | Required |
| treatAsThreat | The treatAsThreat type. Possible values are: Malicious, Suspicious, UNDEFINED. | Required |
| query_lang | The query language version. Supported values are "1.0" and "2.0". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.StarRule.ID | String | The STAR rule ID. |
| SentinelOne.StarRule.Name | String | The STAR rule name. |
| SentinelOne.StarRule.Status | String | The status of the STAR rule. |
| SentinelOne.StarRule.Severity | String | The severity of the STAR rule. |
| SentinelOne.StarRule.Description | String | The description of the STAR rule. |
| SentinelOne.StarRule.NetworkQuarantine | Boolean | The network quarantine of the STAR rule. |
| SentinelOne.StarRule.TreatAsThreat | String | The Treat As Threat of the STAR rule. |
| SentinelOne.StarRule.ExpirationMode | String | The expiration mode of the STAR rule. |
| SentinelOne.StarRule.ExpirationDate | String | The expiration date of the STAR rule. |
| SentinelOne.StarRule.ScopeHierarchy | String | The scope hierarchy of the STAR rule. |
| SentinelOne.StarRule.CreatedAt | String | The created time for the STAR rule. |
| SentinelOne.StarRule.UpdatedAt | String | The updated time for the STAR rule. |
| SentinelOne.StarRule.QueryLanguage | String | The Query language for the STAR rule. |

### sentinelone-get-star-rules

***
Get a list of custom detection rules for a given scope. Relevant for API version 2.1.

#### Base Command

`sentinelone-get-star-rules`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| status | A comma-separated list of the status of the STAR rule. Available options are: "Activating, Active, Deleted, Deleting, Disabled, Disabling and Draft".Example: "Draft,Active". | Optional |
| creator_contains | Free-text filter by rule creator (supports multiple values). Example: "Service Pack 1". | Optional |
| queryType | Return rules with the filtered type. Example: "events". Possible values are: events, processes. | Optional |
| query | Free-text filter by S1 query (supports multiple values). Example: "Service Pack 1". | Optional |
| description_contains | Free-text filter by rule description (supports multiple values). Example: "Service Pack 1". | Optional |
| ruleIds | A comma-separated list of Rules IDs. Example: "225494730938493804,225494730938493915". | Optional |
| name_contains | Free-text filter by rule name (supports multiple values). Example: "Service Pack 1". | Optional |
| accountIds | A comma-separated list of Account IDs to filter by. Example: "225494730938493804,225494730938493915". | Optional |
| expirationMode | Return rules with the filtered expiration mode. Example: "Permanent". Possible values are: Temporary, Permanent. | Optional |
| limit | Limit number of returned items (1-1000). Example: "10". | Optional |
| siteIds | A comma-separated list of site IDs to filter by. Example: "225494730938493804,225494730938493915". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.StarRule.ID | Number | The STAR rule ID. |
| SentinelOne.StarRule.Creator | string | The STAR rule creator. |
| SentinelOne.StarRule.Name | string | The STAR rule name. |
| SentinelOne.StarRule.Status | string | The STAR rule status. |
| SentinelOne.StarRule.Severity | string | The STAR rule severity. |
| SentinelOne.StarRule.GeneratedAlerts | Number | The number of STAR rule generated alerts. |
| SentinelOne.StarRule.Description | string | The STAR rule description. |
| SentinelOne.StarRule.StatusReason | string | The STAR rule status reason. |
| SentinelOne.StarRule.ExpirationMode | string | The STAR rule expiration mode. |
| SentinelOne.StarRule.ExpirationDate | Date | The STAR rule expiration date. |
| SentinelOne.StarRule.Expired | Boolean | Whether the STAR rule expired. |

### sentinelone-update-star-rule

***
Updates a custom STAR rule. Relevant for API version 2.1.

#### Base Command

`sentinelone-update-star-rule`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| rule_id | Rule ID  Example: "225494730938493804". | Required |
| name | The name of the STAR rule. | Required |
| rule_severity | The rule severity. Possible values are: Low, Medium, High, Critical. | Required |
| expiration_mode | Type of expiration mode. Possible values are: Permanent, Temporary. | Required |
| query_type | Type of the query. For now it's "events". Possible values are: events, processes. | Required |
| query | The query string for which to return events. | Required |
| description | The description of the STAR rule. | Optional |
| expiration_date | If expiration mode is "Temporary" then it should be supplied, for example, "2019-08-03T04:49:26.257525Z". | Optional |
| site_ids | A comma-separated list of site IDs. | Optional |
| group_ids | A comma-separated list of group IDs. | Optional |
| account_ids | A comma-separated list of account IDs. | Optional |
| network_quarantine | Whether to enable the network quarantine of the STAR rule. Possible values are: true, false. | Required |
| treatAsThreat | The treatAsThreat. Possible values are: Malicious, Suspicious, UNDEFINED. | Required |
| query_lang | The query language version. Supported values are "1.0" and "2.0". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.StarRule.ID | String | The STAR rule ID. |
| SentinelOne.StarRule.Name | String | The STAR rule name. |
| SentinelOne.StarRule.Status | String | The status of the STAR rule. |
| SentinelOne.StarRule.Severity | String | The severity of the STAR rule. |
| SentinelOne.StarRule.Description | String | The description of the STAR rule. |
| SentinelOne.StarRule.NetworkQuarantine | Boolean | The network quarantine of the STAR rule. |
| SentinelOne.StarRule.TreatAsThreat | String | The Treat As Threat of the STAR rule. |
| SentinelOne.StarRule.ExpirationMode | String | The expiration mode of the STAR rule. |
| SentinelOne.StarRule.ExpirationDate | String | The expiration date of the STAR rule. |
| SentinelOne.StarRule.ScopeHierarchy | String | The scope hierarchy of the STAR rule. |
| SentinelOne.StarRule.CreatedAt | String | The created time for the STAR rule. |
| SentinelOne.StarRule.UpdatedAt | String | The updated time for the STAR rule. |
| SentinelOne.StarRule.QueryLanguage | String | The Query language for the STAR rule. |

### sentinelone-enable-star-rules

***
Activate Custom Detection rules that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-enable-star-rules`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| rule_ids | A comma-separated list of STAR rule IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.StarRule.ID | String | The Rule ID. |
| SentinelOne.StarRule.Enabled | Boolean | Whether the STAR rule was successfully enabled. |

### sentinelone-disable-star-rules

***
Disable Custom Detection rules that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-disable-star-rules`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| rule_ids | A comma-separated list of STAR rule IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.StarRule.ID | String | The Rule ID. |
| SentinelOne.StarRule.Disabled | Boolean | Whether the STAR rule was successfully disabled. |

### sentinelone-delete-star-rule

***
Deletes Custom Detection Rules that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-delete-star-rule`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| rule_ids | A comma-separated list of STAR rule IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.StarRule.ID | String | The Rule ID. |
| SentinelOne.StarRule.Deleted | Boolean | Whether the STAR rule was successfully deleted. |

### sentinelone-get-blocklist

***
Retrieve the blocklist ("blacklist" in SentinelOne documentation). You can filter by SHA1 or SHA256 hash. If the global flag is true, then group_ids, site_ids, and account_ids are ignored.

#### Base Command

`sentinelone-get-blocklist`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| global | Whether the global list is accessible. (Same as `tenant` flag in API docs.). Possible values are: true, false. Default is true. | Optional |
| group_ids | Comma-separated list of group IDs to filter by. | Optional |
| site_ids | Comma-separated list of site IDs to filter by. | Optional |
| account_ids | Comma-separated list of account IDs to filter by. | Optional |
| offset | The number of records to skip (for paging). Default is 0. | Optional |
| limit | The maximum number of records to return. Default is 1000. | Optional |
| hash | Hash to search for in the blocklist. | Optional |
| sha1 | SHA1 hash to search for in the blocklist. | Optional |
| sha256Value | SHA256 hash to search for in the blocklist. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Blocklist.UserId | String | User ID. |
| SentinelOne.Blocklist.UpdatedAt | String | When entry was most recently updated. |
| SentinelOne.Blocklist.Value | String | File hash. |
| SentinelOne.Blocklist.ScopePath | String | SentinelOne list scope. |
| SentinelOne.Blocklist.Type | String | Block list type. |
| SentinelOne.Blocklist.Source | String | Source of entry. |
| SentinelOne.Blocklist.ID | String | Entry ID. |
| SentinelOne.Blocklist.CreatedAt | String | Date entry was created. |
| SentinelOne.Blocklist.Description | String | Description of the blocklist. |
| SentinelOne.Blocklist.OSType | String | Operating system type block is enforced on. |
| SentinelOne.Blocklist.ScopeName | String | Name of the blocklist scope. |

### sentinelone-add-hash-to-blocklist

***
Add a hash to the blocklist in SentinelOne.  
If a scope is provided (site, account, or group), the hash will be added to that specific scope.  
If no scope is provided, the hash will be added to the global blocklist.

#### Base Command

`sentinelone-add-hash-to-blocklist`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sha1 | SHA1 hash to add to the blocklist. | Optional |
| sha256Value | SHA256 hash to add to the blocklist. | Optional |
| source | String describing the source of the block. Default is XSOAR. | Optional |
| os_type | Type of operating system. Possible values are: windows, linux, macos. | Required |
| description | Note stored in SentinelOne about the block. Default is Blocked from XSOAR. | Optional |
| site_ids | Comma-separated string of site IDs to add the hash to. | Optional |
| account_ids | Comma-separated string of account IDs to add the hash to. | Optional |
| group_ids | Comma-separated string of group IDs to add the hash to. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.AddHashToBlocklist.hash | unknown | Hash of the file. |
| SentinelOne.AddHashToBlocklist.status | unknown | Status of the action to add a hash to the blocklist. |

### sentinelone-remove-hash-from-blocklist

***
Remove a hash from the blocklist in SentinelOne.  
If a scope is provided (site, account, or group), the hash will be removed from that specific scope.  
If no scope is provided, the hash will be removed from the global blocklist.

#### Base Command

`sentinelone-remove-hash-from-blocklist`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| sha1 | SHA1 hash to remove from the blocklist. | Optional |
| sha256Value | SHA256 hash to remove from the blocklist. | Optional |
| os_type | Optional operating system type. If not supplied, will remove the SHA1 hash across all platforms. Possible values are: windows, macos, linux. | Optional |
| site_ids | Comma-separated string of site IDs to remove the hash from. | Optional |
| account_ids | Comma-separated string of account IDs to remove the hash from. | Optional |
| group_ids | Comma-separated string of group IDs to remove the hash from. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.RemoveHashFromBlocklist.hash | unknown | Hash of the file. |
| SentinelOne.RemoveHashFromBlocklist.status | unknown | Status of the action to remove a hash from the blocklist. |

### sentinelone-fetch-file

***
Invokes a fetch files command against an agent endpoint.

#### Base Command

`sentinelone-fetch-file`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_id | Agent ID to retrieve the file from. | Required |
| file_path | File path to download the file from. | Required |
| password | Password to protect the zip file with. | Required |

#### Context Output

There is no context output for this command.

### sentinelone-download-fetched-file

***
Download a file fetched using th sentinelone-fetch-file command to submit the request and the sentinelone-get-activities command to get the download path.

#### Base Command

`sentinelone-download-fetched-file`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_id | SentinelOne agent ID. Default is Agent ID. | Required |
| activity_id | Activity ID in the get-activities command. | Required |
| password | Password used in the sentinelone-fetch-file command. | Required |

#### Context Output

There is no context output for this command.

### sentinelone-write-threat-note

***
Add a threat note to one or more threats. Relevant for API version 2.1.

#### Base Command

`sentinelone-write-threat-note`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_ids | A comma-separated list of threat IDs. | Required |
| note | Threat Note Text. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.Note | String | The threat note. |
| SentinelOne.Threat.Status | String | Whether the note was added successfully. |

### sentinelone-create-ioc

***
Add an IoC to the Threat Intelligence database. Relevant for API version 2.1.

#### Base Command

`sentinelone-create-ioc`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| name | Threat Intelligence indicator name. | Required |
| source | The source of the identified Threat Intelligence indicator. | Required |
| type | The type of the Threat Intelligence indicator. Possible values are: DNS, IPV4, IPV6, MD5, SHA1, SHA256, URL. | Required |
| method | The comparison method used by SentinelOne to trigger the event. Possible values are: EQUALS. | Required |
| validUntil | Expiration date for the Threat Intelligence indicator. | Required |
| value | The value of the Threat Intelligence indicator. | Required |
| account_ids | List of account IDs to filter by. | Required |
| externalId | The unique identifier of the indicator as provided by the Threat Intelligence source. | Optional |
| description | Description of the Threat Intelligence indicator. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.IOC.UUID | String | The IOC UUID. |
| SentinelOne.IOC.Name | String | Threat Intelligence indicator name. |
| SentinelOne.IOC.Source | String | The source of the identified Threat Intelligence indicator. |
| SentinelOne.IOC.Type | String | The type of the Threat Intelligence indicator. |
| SentinelOne.IOC.BatchId | String | The IOC batch ID. |
| SentinelOne.IOC.Creator | String | The IOC creator. |
| SentinelOne.IOC.Scope | String | The IOC scope. |
| SentinelOne.IOC.ScopeId | String | The IOC scope ID. |
| SentinelOne.IOC.ValidUntil | String | Expiration date for the Threat Intelligence indicator. |
| SentinelOne.IOC.Description | String | Description of the Threat Intelligence indicator. |
| SentinelOne.IOC.ExternalId | String | The unique identifier of the indicator as provided by the Threat Intelligence source. |

### sentinelone-delete-ioc

***
Delete an IOC from the Threat Intelligence database that matches a filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-delete-ioc`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | List of account IDs to filter by. | Required |
| uuids | UUID of Threat Intelligence indicator. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.IOC.UUID | String | The IOC UUID. |
| SentinelOne.IOC.Deleted | Boolean | Whether the Threat Intelligence indicator was deleted. |

### sentinelone-get-iocs

***
Get the IOCs of a specified account that match the filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-get-iocs`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | List of account IDs to filter by. | Required |
| limit | Limit number of returned items (1-1000). Default is 1000. | Optional |
| upload_time_gte | The time (greater than or equal to) at which the Threat Intelligence indicator was uploaded to the SentinelOne database. Example: "2022-07-13T20:33:29.007906Z". | Optional |
| upload_time_lte | The time (less than or equal to) at which the Threat Intelligence indicator was uploaded to the SentinelOne database. Example: "2022-07-13T20:33:29.007906Z". | Optional |
| cursor | Cursor position returned by the last request. Should be used for iterating over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=". | Optional |
| uuids | A list of unique IDs of the parent process of the indicator of compromise. Example: "2cffae871197f20d864fe8363eee6651". | Optional |
| type | The type of the Threat Intelligence indicator. Possible values are: DNS, IPV4, IPV6, MD5, SHA1, SHA256, URL. | Optional |
| batch_id | Unique ID of the uploaded indicators batch. Example: "atmtn000000028a881bcf939dc6d92ab55443". | Optional |
| source | List of the sources of the identified Threat Intelligence indicator. Example: "AlienVault". | Optional |
| value | The value of the Threat Intelligence indicator. Example: "175.0.x.x". | Optional |
| external_id | The unique identifier of the indicator as provided by the Threat Intelligence source. Example: "e277603e-1060-5ad4-9937-c26c97f1ca68". | Optional |
| name_contains | A comma-separated list of free-text filtered by the indicator name. Example: "foo.dll". | Optional |
| creator_contains | A comma-separated list of free-text filtered by the user who uploaded the Threat Intelligence indicator. Example: "admin@sentinelone.com". | Optional |
| description_contains | A comma-separated list of free-text filtered by the description of the indicator. Example: "Malicious-activity". | Optional |
| category_in | The categories of the Threat Intelligence indicator. Example: The malware type associated with the IOC. | Optional |
| updated_at_gte | The time (greater or equal to) at which the indicator was last updated in the SentinelOne database. Example: "2021-07-13T20:33:29.007906Z". | Optional |
| updated_at_lte | The time (less than or equal to) at which the indicator was last updated in the SentinelOne database. Example: "2021-07-13T20:33:29.007906Z". | Optional |
| creation_time_gte | Creation time (greater than or equal to) as set by the user. Example: "2021-07-13T20:33:29.007906Z". | Optional |
| creation_time_lte | Creation time (less than or equal to) as set by the user. Example: "2021-07-13T20:33:29.007906Z". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.IOC.UUID | String | The IOC UUID. |
| SentinelOne.IOC.Creator | String | Threat Intelligence indicator creator. |
| SentinelOne.IOC.Name | String | Threat Intelligence indicator name. |
| SentinelOne.IOC.Value | String | Threat Intelligence indicator value. |
| SentinelOne.IOC.Description | String | Threat Intelligence indicator description. |
| SentinelOne.IOC.Type | String | Threat Intelligence indicator type. |
| SentinelOne.IOC.ExternalId | String | Threat Intelligence indicator external ID. |
| SentinelOne.IOC.Source | String | Threat Intelligence indicator source. |
| SentinelOne.IOC.UploadTime | String | Threat Intelligence indicator upload time. |
| SentinelOne.IOC.ValidUntil | String | Threat Intelligence indicator expiration time. |

### sentinelone-create-power-query

***
Deprecated. Start a Deep Visibility Power query to get back status and potential results (ping afterwards using the queryId if query has not finished). Relevant for API version 2.1

#### Base Command

`sentinelone-create-power-query`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query | Events matching the query search term will be returned. | Required |
| from_date | Events created after this timestamp. | Required |
| to_date | Events created before or at this timestamp. | Required |
| limit | Limit number of returned items (1-100000). | Optional |

#### Context Output

There is no context output for this command.

### sentinelone-ping-power-query

***
Deprecated. Ping a Deep Visibility Power query using the queryId argument if results have not returned from an initial Power query or a previous ping. Relevant for API version 2.1.

#### Base Command

`sentinelone-ping-power-query`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| queryId | QueryId. | Required |

#### Context Output

There is no context output for this command.

### sentinelone-update-threats-status

***
Updates the incident status to a group of threats that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-update-threats-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| status | Incident status. Possible values are: in_progress, resolved, unresolved. | Required |
| threat_ids | A comma-separated list of threat IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.Updated | Boolean | Whether the threat was successfully updated. |
| SentinelOne.Threat.Status | String | Name of the status performed on the threats. |

### sentinelone-update-alerts-status

***
Updates the incident status to a group of alerts that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-update-alerts-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| status | Incident status. Possible values are: in_progress, resolved, unresolved. | Required |
| alert_ids | A comma-separated list of alert IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Alert.ID | String | The alert ID. |
| SentinelOne.Alert.Updated | Boolean | Whether the alert was successfully updated. |
| SentinelOne.Alert.Status | String | The status performed on the alerts. |

### sentinelone-expire-site

***
Expire the site of the given ID

#### Base Command

`sentinelone-expire-site`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| site_id | A valid site ID. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Site.ID | String | The site ID. |
| SentinelOne.Site.Name | String | The site name. |
| SentinelOne.Site.State | String | The site state. |
| SentinelOne.Site.SKU | String | The SKU of product features active for this site. |
| SentinelOne.Site.SiteType | String | The site type. |
| SentinelOne.Site.Suite | String | The site suite. |
| SentinelOne.Site.TotalLicenses | String | The total licenses. |
| SentinelOne.Site.AccountID | String | The account ID. |
| SentinelOne.Site.Creator | String | Full name of the creating user. |
| SentinelOne.Site.CreatorID | String | ID of the creating user. |
| SentinelOne.Site.Description | String | Description of the site. |
| SentinelOne.Site.Expiration | String | Expiration date of the site. |

### sentinelone-fetch-threat-file

***
Fetch a file associated with the threat that matches the filter.

#### Base Command

`sentinelone-fetch-threat-file`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_id | Please provide the Valid Threat ID. Example: 14629133470822878. | Required |
| password | File encryption password. (At least 10 characters, three out of this list "uppercase", "lowercase", "digits" and "symbols" are mandatory. Maximum length is 256 characters.). | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.Downloadable | Boolean | Whether the file is downloadable. |
| SentinelOne.Threat.ZippedFile | String | Details of the zipped folder. |

### sentinelone-get-alerts

***
Get the list of alerts that matches the filter provided. Relevant for API version 2.1.

#### Base Command

`sentinelone-get-alerts`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| created_from | Greater than or equal to the time created. Example: "2018-02-27T04:49:26.257525Z", "10 days", "2 hours","5 months". | Required |
| created_until | Less than or equal to the time created. Example: "2018-02-27T04:49:26.257525Z", "10 days", "2 hours","5 months". | Optional |
| ruleName | Free-text filter by rule name. Example: "rule1". | Optional |
| incidentStatus | Incident status. Example: "IN_PROGRESS". | Optional |
| analystVerdict | Analyst verdict. Example: "TRUE_POSITIVE". | Optional |
| alert_ids | A comma-separated list of alert IDs. | Optional |
| limit | Limit number of returned items (1-1000). Default is 1000. | Optional |
| site_ids | A comma-separated list of site IDs to filter by. Example: "225494730938493804,225494730938493915". | Optional |
| cursor | Cursor position returned by the last request. Should be used for iterating over more than 1000 items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Alert.EventType | String | Event type. |
| SentinelOne.Alert.RuleName | String | The rule name. |
| SentinelOne.Alert.SrcProcUser | String | Source process user. |
| SentinelOne.Alert.SrcProcName | String | Source process name. |
| SentinelOne.Alert.SrcProcPath | String | Source process file path. |
| SentinelOne.Alert.SrcProcCommandline | String | The command line |
| SentinelOne.Alert.SrcProcSHA1 | String | Source process SHA1 file hash. |
| SentinelOne.Alert.SrcProcStartTime | String | PID start time. |
| SentinelOne.Alert.SrcProcStorylineId | String | Source process story line ID. |
| SentinelOne.Alert.SrcParentProcName | String | Source parent process name. |
| SentinelOne.Alert.SrcParentProcPath | String | Source parent process file path. |
| SentinelOne.Alert.SrcParentProcCommandline | String | Source parent process command line. |
| SentinelOne.Alert.SrcParentProcStartTime | String | PID start time. |
| SentinelOne.Alert.SrcParentProcUser | String | Source parent process user. |
| SentinelOne.Alert.SrcParentProcSHA1 | String | Source parent process SHA1 file hash. |
| SentinelOne.Alert.SrcProcSignerIdentity | String | Source process file signer identity. |
| SentinelOne.Alert.SrcParentProcSignerIdentity | String | Source parent process file signer identity. |
| SentinelOne.Alert.AlertCreatedAt | String | The the alert was created. |
| SentinelOne.Alert.AlertId | String | Alert ID. |
| SentinelOne.Alert.AnalystVerdict | String | Analyst verdict. |
| SentinelOne.Alert.IncidentStatus | String | Incident status |
| SentinelOne.Alert.EndpointName | String | Endpoint name |
| SentinelOne.Alert.AgentId | String | Agent ID. |
| SentinelOne.Alert.AgentUUID | String | Agent UUID. |
| SentinelOne.Alert.dvEventId | String | Deep Visibility event ID. |
| SentinelOne.Alert.AgentOS | String | Agent operating system. |
| SentinelOne.Alert.AgentVersion | String | Agent version. |
| SentinelOne.Alert.SiteId | String | Site ID. |
| SentinelOne.Alert.RuleId | String | Rule ID. |

### sentinelone-get-platform-rules

***
Gets the Detection Library platform rules that carry a given tag. "Emerging Threat" is a label on the rule and not on the alert, so alerts cannot be filtered by it directly. Use this command to list the Emerging Threats rules, then pass their names in the rule_name argument of the sentinelone-get-uam-alerts-by-rule-name command to retrieve the alerts they triggered. Relevant for API version 2.1.

#### Base Command

`sentinelone-get-platform-rules`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| tags | The Detection Library tag the platform rules must carry. Use "emergingThreat" to list the Emerging Threats rules. Possible values are: emergingThreat, autoDefault, core. Default is emergingThreat. | Optional |
| scope_level | The scope level to retrieve the rules for. The API rejects requests without it. Possible values are: global, account, site, group. | Required |
| scope_id | The account, site or group ID matching the scope level. Required unless scope_level is "global", and must be omitted when it is "global". | Optional |
| limit | The limit on the number of returned items (1-1000). Default is 50. | Optional |
| cursor | The cursor position returned by the last request. Should be used for iterating over more than the requested limit of items. Example: "YWdlbnRfaWQ6NTgwMjkzODE=". | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.PlatformRule.ID | String | The platform rule ID. |
| SentinelOne.PlatformRule.Name | String | The platform rule name. |
| SentinelOne.PlatformRule.Severity | String | The platform rule severity. |
| SentinelOne.PlatformRule.Status | String | The platform rule status. |
| SentinelOne.PlatformRule.Tags | Unknown | The tags of the platform rule. |
| SentinelOne.PlatformRule.Sources | Unknown | The data sources of the platform rule. |
| SentinelOne.PlatformRule.AttackSurfaces | Unknown | The attack surfaces covered by the platform rule. |
| SentinelOne.PlatformRule.RuleInstanceIds | Unknown | The IDs of the rule instances created from the platform rule, including deleted ones. |
| SentinelOne.Cursor.PlatformRule | String | The cursor to use to get the next page of platform rules. |

#### Command example

```!sentinelone-get-platform-rules tags=emergingThreat scope_level=account scope_id=100000000000000001 limit=50```

#### Context Example

```json
{
    "SentinelOne": {
        "PlatformRule": [
            {
                "ID": "1000000000000000010",
                "Name": "Browser Launch with Suspicious Calendaromatic Command-Line Arguments",
                "Severity": "High",
                "Status": "Active",
                "Tags": [
                    "autoDefault",
                    "emergingThreat"
                ],
                "Sources": [
                    "SentinelOne"
                ],
                "AttackSurfaces": [
                    "Endpoint"
                ],
                "RuleInstanceIds": [
                    "1000000000000000012",
                    "1000000000000000011"
                ]
            }
        ]
    }
}
```

#### Human Readable Output

>### Sentinel One - Platform Rules tagged 'emergingThreat'
>
>|ID|Name|Severity|Status|Tags|Sources|Attack Surfaces|
>|---|---|---|---|---|---|---|
>| 1000000000000000010 | Browser Launch with Suspicious Calendaromatic Command-Line Arguments | High | Active | autoDefault,<br>emergingThreat | SentinelOne | Endpoint |

### sentinelone-get-uam-alerts-by-rule-name

***
Gets the UAM alerts triggered by the given rules, by rule name. Use it with the rule names returned by the sentinelone-get-platform-rules command to retrieve the alerts triggered by Emerging Threats rules. Relevant for API version 2.1.

#### Base Command

`sentinelone-get-uam-alerts-by-rule-name`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| rule_name | A comma-separated list of rule names, for example the names returned by the sentinelone-get-platform-rules command. All the names are searched in a single request. Example: "rule1,rule2". | Required |
| created_from | The start of the creation date and time range (greater than or equal to). Example: "2018-02-27T04:49:26.257525Z", "10 days", "2 hours", "5 months". By default there is no start time. | Optional |
| created_until | The end of the creation date and time range (less than). Example: "2018-02-27T04:49:26.257525Z", "10 days", "2 hours", "5 months". By default there is no end time. | Optional |
| scope_level | The scope level to get the alerts from. With "global", the alerts are not limited to a scope. Possible values are: global, account, site, group. Default is global. | Optional |
| scope_id | A comma-separated list of the account, site or group IDs matching the scope level. Required unless scope_level is "global", and must be omitted when it is "global". | Optional |
| limit | The maximum number of alerts to return in total, newest first. Default is 50. | Optional |
| exact_rule_name_match | Whether to return only alerts whose name exactly matches one of the rule_name values. Possible values are: false, true. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.UAMAlert.ID | String | The UAM alert ID. |
| SentinelOne.UAMAlert.Name | String | The UAM alert name. |
| SentinelOne.UAMAlert.Severity | String | The UAM alert severity. |
| SentinelOne.UAMAlert.Status | String | The UAM alert status. |
| SentinelOne.UAMAlert.AnalystVerdict | String | The UAM alert analyst verdict. |
| SentinelOne.UAMAlert.Classification | String | The UAM alert classification. |
| SentinelOne.UAMAlert.CreatedAt | String | The date and time the UAM alert was created in ISO 8601 format (for example, 2024-01-15T12:34:56Z). |
| SentinelOne.UAMAlert.UpdatedAt | String | The date and time the UAM alert was last updated in ISO 8601 format (for example, 2024-01-15T12:34:56Z). |
| SentinelOne.UAMAlert.DetectionProduct | String | The product that detected the UAM alert. |
| SentinelOne.UAMAlert.AnalyticsUid | String | The ID of the detection analytic (rule) that triggered the UAM alert. |
| SentinelOne.UAMAlert.AssetName | String | The name of the asset the UAM alert was triggered on. |
| SentinelOne.UAMAlert.AgentUuid | String | The UUID of the agent on the asset the UAM alert was triggered on. |

#### Command example

```!sentinelone-get-uam-alerts-by-rule-name rule_name="Potential Yurei Ransomware Execution" scope_level=account scope_id=100000000000000001 limit=50```

#### Context Example

```json
{
    "SentinelOne": {
        "UAMAlert": [
            {
                "ID": "00000000-0000-0000-0000-000000000001",
                "Name": "Potential Yurei Ransomware Execution",
                "Severity": "HIGH",
                "Status": "NEW",
                "AnalystVerdict": "UNDEFINED",
                "Classification": "MANUAL",
                "CreatedAt": "2026-11-30T10:41:29.274Z",
                "UpdatedAt": "2026-11-30T10:41:29.274Z",
                "DetectionProduct": "STAR",
                "AnalyticsUid": "1000000000000000002",
                "AssetName": "DUMMY-HOST-01",
                "AgentUuid": "00000000000000000000000000000001"
            }
        ]
    }
}
```

#### Human Readable Output

>### Sentinel One - UAM Alerts By Rule Name
>
>|ID|Name|Severity|Status|Analyst Verdict|Created At|Asset Name|
>|---|---|---|---|---|---|---|
>| 00000000-0000-0000-0000-000000000001 | Potential Yurei Ransomware Execution | HIGH | NEW | UNDEFINED | 2026-11-30T10:41:29.274Z | DUMMY-HOST-01 |

### sentinelone-get-installed-applications

***
Get the installed applications for a specific agent.

#### Base Command

`sentinelone-get-installed-applications`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_ids | A comma-separated list of agent IDs. Example: 14629133470822878,14627455454652878. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Application.Name | String | The application name. |
| SentinelOne.Application.Publisher | String | The publisher. |
| SentinelOne.Application.Size | String | The size of the application in bytes. |
| SentinelOne.Application.Version | String | The version of the application. |
| SentinelOne.Application.InstalledOn | String | The date the application was installed. |

### sentinelone-initiate-endpoint-scan

***
Initiate the endpoint virus scan on provided agent IDs.

#### Base Command

`sentinelone-initiate-endpoint-scan`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_ids | A comma-separated list of Agent IDs. Example: 14629133470822878,14627455454652878. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.AgentID | String | The Agent ID. |
| SentinelOne.Agent.Initiated | Boolean | Whether the scan was initiated. |

### sentinelone-remove-item-from-whitelist

***
Remove an item from the SentinelOne exclusion list

#### Base Command

`sentinelone-remove-item-from-whitelist`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| item | Value of the item to be removed from the exclusion list. | Required |
| os_type | OS type. Can be "windows", "windows_legacy", "macos", or "linux". Possible values are: windows, windows_legacy, macos, linux. | Optional |
| exclusion_type | Exclusion item type. The options are: file_type, path, white_hash, certificate, or browser. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.RemoveItemFromWhitelist.status | String | Status on if items were removed from whitelist or not found on whitelist. |
| SentinelOne.RemoveItemFromWhitelist.item | String | Item removed fom whitelist. |

### sentinelone-run-remote-script

***
Run a remote script that was uploaded to the SentinelOne Script Library.

#### Base Command

`sentinelone-run-remote-script`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | A comma-separated list of account IDs. | Required |
| output_destination | Output destination. Possible values: DataSetCloud/Local/None/SentinelCloud. Possible values are: DataSetCloud, Local, None, SentinelCloud. | Required |
| task_description | Task description. | Required |
| script_id | Script ID. | Required |
| output_directory | Output directory. | Optional |
| agent_ids | A comma-separated list of agent IDs on which the script should run. | Required |
| singularity_xdr_Keyword | Singularityxdr keyword. | Optional |
| singularity_xdr_Url | Singularityxdr keyword. | Optional |
| api_key | Api key. | Optional |
| input_params | Input params. | Optional |
| password | Password. | Optional |
| script_runtime_timeout_seconds | Script runtime timout in seconds for current execution. | Optional |
| requires_approval | If set to true, execution will require approval. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.RunRemoteScript.pendingExecutionId | string | ID of the created pending execution. Present only if pending flag is true. |
| SentinelOne.RunRemoteScript.pending | boolean | Flag indicating if the requested script execution requires approval and is created as a pending execution. |
| SentinelOne.RunRemoteScript.affected | number | Number of entities affected by the requested operation. |
| SentinelOne.RunRemoteScript.parentTaskId | string | The parent task ID of the script execution task. Null in case of pending execution. |

### sentinelone-get-remote-script-task-status

***
Get remote script tasks using a variety of filters.

#### Base Command

`sentinelone-get-remote-script-task-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | A comma-separated list of account IDs. Example: '225494730938493804,225494730938493915'. | Optional |
| computer_name_contains | Free-text filter by agent computer name (supports multiple values). | Optional |
| count_only | If true, only total number of items will be returned, without any of the actual objects. | Optional |
| created_at_gt | Created at greater than datetime. Example: '2018-02-27T04:49:26.257525Z'. | Optional |
| created_at_gte | Created at greater or equal than datetime. Example: '2018-02-27T04:49:26.257525Z'. | Optional |
| created_at_lt | Created at lesser than datetime. Example: '2018-02-27T04:49:26.257525Z'. | Optional |
| created_at_lte | Created at lesser or equal than datetime. Example: '2018-02-27T04:49:26.257525Z'. | Optional |
| cursor | Cursor position returned by the last request. Use to iterate over more than 1000 items. Example: 'YWdlbnRfaWQ6NTgwMjkzODE='. | Optional |
| description_contains | Only include tasks with specific description. | Optional |
| detailed_status_contains | Only include tasks with specific detailed status. | Optional |
| group_ids | Comma-separated list of Group IDs to filter by. Example: '225494730938493804,225494730938493915'. | Optional |
| ids | Comma-separated list of IDs to filter by. Example: '225494730938493804,225494730938493915'. | Optional |
| initiated_by_contains | Only include tasks from specific initiating user. | Optional |
| limit | Limit number of returned items (1-1000). Example: '10'. | Optional |
| parent_task_id | Parent task ID to fetch the status by. Example: '225494730938493804'. | Required |
| parent_task_id_in | Comma-separated list of IDs to filter by. | Optional |
| query | A free-text search term that will match applicable attributes (sub-string match). | Optional |
| site_ids | Comma-separated list of Site IDs to filter by. Example: '225494730938493804,225494730938493915'. | Optional |
| status | Status of the script task. Example: 'created'. | Optional |
| tenant | A tenant scope request. | Optional |
| updated_at_gt | Updated at greater than datetime. Example: '2018-02-27T04:49:26.257525Z'. | Optional |
| updated_at_gte | Updated at greater or equal than datetime. Example: '2018-02-27T04:49:26.257525Z'. | Optional |
| updated_at_lt | Updated at lesser than datetime. Example: '2018-02-27T04:49:26.257525Z'.  | Optional |
| updated_at_lte | Updated at lesser or equal than datetime. Example: '2018-02-27T04:49:26.257525Z'. | Optional |
| uuid_contains | Free-text filter by agent UUID (supports multiple values). | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.GetRemoteScript.id | string | ID of the task. |
| SentinelOne.GetRemoteScript.accountId | string | Account ID where this script is executed. |
| SentinelOne.GetRemoteScript.accountName | string | Account name where this script is executed. |
| SentinelOne.GetRemoteScript.agentId | string | Agent ID where this script is executed. |
| SentinelOne.GetRemoteScript.agentIsActive | boolean | The status of the agent. |
| SentinelOne.GetRemoteScript.agentMachineType | string | Agent machine type. |
| SentinelOne.GetRemoteScript.agentOsType | string | Agent operating system type. |
| SentinelOne.GetRemoteScript.agentUuid | string | Agent UUID. |
| SentinelOne.GetRemoteScript.createdAt | string | The script created at datetime. |
| SentinelOne.GetRemoteScript.description | string | The description of the remote script. |
| SentinelOne.GetRemoteScript.detailedStatus | string | The detailed status of the remote script. |
| SentinelOne.GetRemoteScript.groupId | string | Group ID where this script is executed. |
| SentinelOne.GetRemoteScript.groupName | string | Group name where this script is executed. |
| SentinelOne.GetRemoteScript.initiatedBy | string | Remote script initiate by. |
| SentinelOne.GetRemoteScript.initiatedById | string | ID of the remote script initiator. |
| SentinelOne.GetRemoteScript.parentTaskId | string | Parent task ID of the remote script. |
| SentinelOne.GetRemoteScript.siteId | string | Site ID where this script is executed. |
| SentinelOne.GetRemoteScript.siteName | string | Site name where this script is executed. |
| SentinelOne.GetRemoteScript.status | string  | Status of the remote script. |
| SentinelOne.GetRemoteScript.statusCode | string | Status code of the remote script. |
| SentinelOne.GetRemoteScript.statusDescription | string | Status description of the remote script. |
| SentinelOne.GetRemoteScript.type | string | Type of remote script. |
| SentinelOne.GetRemoteScript.updateAt | string | Remote script upated at. |

### sentinelone-get-remote-script-task-results

***
Get a script's result download URL.

#### Base Command

`sentinelone-get-remote-script-task-results`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| computer_names | A comma-separated list of partial or whole computer names, which ran scripts. | Optional |
| task_ids | A comma-separated list of task IDs to get a download link for. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.RemoteScriptResults.taskId | string | ID of the task. |
| SentinelOne.RemoteScriptResults.fileName | string | File name. |
| SentinelOne.RemoteScriptResults.downloadUrl | string | Download URL. |

### sentinelone-remote-script-automate-results

***
Automate a remote script's execution cycle and return the script's results.

#### Base Command

`sentinelone-remote-script-automate-results`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | A comma-separated list of account IDs. | Required |
| output_destination | Output destination. Possible values are: DataSetCloud, Local, None, SentinelCloud. | Required |
| task_description | Task description. | Required |
| script_id | Script ID. | Required |
| output_directory | Output directory. | Optional |
| agent_ids | A comma-separated list of agent IDs on which the script should run. | Required |
| singularity_xdr_Keyword | Singularity XDR keyword. | Optional |
| singularity_xdr_Url | Singularity XDR URL. | Optional |
| api_key | API key. | Optional |
| input_params | Input parameters. | Optional |
| password | Password. | Optional |
| script_runtime_timeout_seconds | Script runtime timeout in seconds for current execution. | Optional |
| requires_approval | If set to true, execution will require approval. | Optional |
| interval | Indicates how long to wait between command execution (in seconds) when 'polling' argument is true. Minimum value is 10 seconds. Default is 60. | Optional |
| timeout | Indicates the time in seconds until the polling sequence timeouts. Default is 600. | Optional |
| parent_task_id | Parent task ID to fetch the status by. Example: '225494730938493804'. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.RemoteScriptResults.taskId | string | ID of the task. |
| SentinelOne.RemoteScriptResults.fileName | string | File name. |
| SentinelOne.RemoteScriptResults.downloadUrl | string | Download URL. |

### sentinelone-get-power-query-results

***
Automate a power query and return the query results. (The maximum timeout of 300 seconds is allowed.)

#### Base Command

`sentinelone-get-power-query-results`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | A comma-separated list of account IDs. | Optional |
| site_ids | A comma-separated list of site IDs on which the query should run. | Optional |
| query | Events matching the query search term will be returned. | Required |
| from_date | Events created after this date. Example: '2018-02-27T04:49:26.257525Z'. | Required |
| to_date | Events created before or at this date. Example: '2018-02-27T04:49:26.257525Z'. | Required |
| limit | Limit number of returned items (1-100000). | Optional |
| interval | Indicates how long to wait between command execution (in seconds) when 'polling' argument is true. Minimum value is 10 seconds. | Optional |
| timeout | Indicates the time in seconds until the polling sequence timeouts. | Optional |
| query_id | QueryId. Example: pq3be5e2747f716cxxxxxxxxxxxxx20a0. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.PowerQuery.ResultIndex | List | Result from the power query in list of objects format |

### get-mapping-fields

***
Returns the list of fields for an incident type.

#### Base Command

`get-mapping-fields`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |

#### Context Output

There is no context output for this command.

### update-remote-system

***
Pushes local changes to the remote system.

#### Base Command

`update-remote-system`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |

#### Context Output

There is no context output for this command.

### get-remote-data

***
Get remote data from a remote incident. This method does not update the current incident, and should be used for debugging purposes.

#### Base Command

`get-remote-data`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| id | The ticket ID. | Required |
| lastUpdate | Retrieve entries that were created after lastUpdate. | Required |

#### Context Output

There is no context output for this command.

### get-modified-remote-data

***
Gets the list of incidents that were modified since the last update time. Note that this method is here for debugging purposes. The get-modified-remote-data command is used as part of a Mirroring feature, which is available from version 6.1.

#### Base Command

`get-modified-remote-data`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| last_update | Retrieve entries that were created after lastUpdate. | Optional |

#### Context Output

There is no context output for this command.

### sentinelone-get-dv-query-status

***
Returns status of a Deep Visibility Query

#### Base Command

`sentinelone-get-dv-query-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| query_id | The queryId that is returned when creating a query under Create Query. Example: "q1xx2xx3". Get the query_id from the "get-query-id" command. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- |--------| --- |
| SentinelOne.Query.Status.progressStatus | string | Progress Query Status |
| SentinelOne.Query.Status.queryModeInfo.lastActivatedAt | string | Last Activated At |
| SentinelOne.Query.Status.queryModeInfo.mode | string | Query Mode |
| SentinelOne.Query.Status.responseState | string | State of the Query |
| SentinelOne.Query.Status.warnings | string | Warnings during Query |
| SentinelOne.Query.Status.QueryId | string | QueryID From Request |

### sentinelone-get-agent-mac

***
Returns network interface details for a given Agent ID. This includes MAC address details and interface description.

#### Base Command

`sentinelone-get-agent-mac`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_id | AgentId of the System. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.MAC | string | Agent network interface details. |
| SentinelOne.MAC.agent_id | string | AgentID |
| SentinelOne.MAC.hostname | string | Hostname |
| SentinelOne.MAC.int_name | string | Interface Name |
| SentinelOne.MAC.ip | string | IP Address |
| SentinelOne.MAC.mac | string | MAC Address |

### sentinelone-get-accounts

***
Returns details of accounts.

#### Base Command

`sentinelone-get-accounts`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_id | Can filter on one account ID. Otherwise, it returns information from all accounts. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Accounts.AccountType | string | The account type. |
| SentinelOne.Accounts.ActiveAgents | number | The account number of active agents. |
| SentinelOne.Accounts.NumberOfSites | number | The account number of sites. |
| SentinelOne.Accounts.State | string | The account state. |
| SentinelOne.Accounts.CreatedAt | string | The account creation date. |
| SentinelOne.Accounts.Expiration | string | The account expiration date. |
| SentinelOne.Accounts.ID | string | The account ID. |
| SentinelOne.Accounts.Name | string | The account name. |

### sentinelone-get-threat-notes

***
Returns threat notes.

#### Base Command

`sentinelone-get-threat-notes`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_id | The ID of the threat. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Notes.CreatedAt | string | The note creation date. |
| SentinelOne.Notes.Creator | string | The note creator. |
| SentinelOne.Notes.CreatorID | string | The note creator ID. |
| SentinelOne.Notes.Edited | boolean | Whether the note was edited or not.. |
| SentinelOne.Notes.ID | string | The note ID. |
| SentinelOne.Notes.Text | string | The note text. |
| SentinelOne.Notes.UpdatedAt | string | The note updated time. |

### sentinelone-list-installed-singularity-marketplace-applications

***
Returns all installed singularity marketplace applications that match the specified filter values.

#### Base Command

`sentinelone-list-installed-singularity-marketplace-applications`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | A comma-separated list of account IDs. | Optional |
| application_catalog_id | Filter results by application catalog id. | Optional |
| creator_contains | Free-text filter by application creator. | Optional |
| ids | A comma-separated list of applications IDs. | Optional |
| name_contains | Free-text filter by application name | Optional |
| site_ids | A comma-separated list of site IDs. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.InstalledApps.ID | string | The application ID. |
| SentinelOne.InstalledApps.Account | string | The account name. |
| SentinelOne.InstalledApps.AccountId | string | The account ID. |
| SentinelOne.InstalledApps.ApplicationCatalogId | string | The application Catalog ID. |
| SentinelOne.InstalledApps.ApplicationCatalogName | string | The application Catalog name. |
| SentinelOne.InstalledApps.AlertMessage | string | The alert message. |
| SentinelOne.InstalledApps.CreatedAt | date | Application created at. |
| SentinelOne.InstalledApps.Creator | string | Application creator. |
| SentinelOne.InstalledApps.CreatorId | string | Application creator ID. |
| SentinelOne.InstalledApps.DesiredStatus | string | Application desired status. |
| SentinelOne.InstalledApps.HasAlert | boolean | Application has alert. |
| SentinelOne.InstalledApps.LastEntityCreatedAt | date | Application last entity created at. |
| SentinelOne.InstalledApps.Modifier | string | Modifier. |
| SentinelOne.InstalledApps.ModifierId | string | Modifier ID. |
| SentinelOne.InstalledApps.ScopeId | string | The scope ID. |
| SentinelOne.InstalledApps.ScopeLevel | string | The scope level. |
| SentinelOne.InstalledApps.Status | string | Status of application. |
| SentinelOne.InstalledApps.UpdatedAt | string | Application updated at. |
| SentinelOne.InstalledApps.ApplicationInstanceName | string | Application instance name. |

### sentinelone-get-service-users

***
Returns all service users that match the specified filter values.

#### Base Command

`sentinelone-get-service-users`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| account_ids | A comma-separated list of account IDs. | Optional |
| role_ids | A comma-separated list of rbac roles to filter by. | Optional |
| ids | A comma-separated list of service user IDs to filter by. | Optional |
| site_ids | A comma-separated list of site IDs. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.ServiceUsers.ID | string | The service user ID. |
| SentinelOne.ServiceUsers.ApiTokenCreatedAt | date | Api token created at. |
| SentinelOne.ServiceUsers.ApiTokenExpiresAt | date | Api token expires at. |
| SentinelOne.ServiceUsers.CreatedAt | date | Service user created at. |
| SentinelOne.ServiceUsers.CreatedById | string | The service user created by Id. |
| SentinelOne.ServiceUsers.CreatedByName | string | The service user created by name. |
| SentinelOne.ServiceUsers.Description | string |  Service user description. |
| SentinelOne.ServiceUsers.LastActivation | date | Last activation date. |
| SentinelOne.ServiceUsers.Name | string | Service user name. |
| SentinelOne.ServiceUsers.Scope | string | Service user scope. |
| SentinelOne.ServiceUsers.UpdatedAt | date | Service user updated at. |
| SentinelOne.ServiceUsers.UpdatedById | string | Service user updated by Id. |
| SentinelOne.ServiceUsers.UpdatedByName | string | Service user updated by name. |
| SentinelOne.ServiceUsers.ScopeRolesRoleId | string | Scope roles role Id. |
| SentinelOne.ServiceUsers.ScopeRolesRoleName | string | Scope roles role name. |
| SentinelOne.ServiceUsers.ScopeRolesAccountName | string | Scope roles account name. |
| SentinelOne.ServiceUsers.ScopeRolesId | string | Scope roles Id. |

### Incident Mirroring

You can enable incident mirroring between Cortex XSOAR incidents and SentinelOne v2 corresponding events (available from Cortex XSOAR version 6.0.0).
To set up the mirroring:

1. Enable *Fetching incidents* in your instance configuration.
2. In the *Mirroring Direction* integration parameter, select in which direction the incidents should be mirrored:

    | **Option** | **Description** |
    | --- | --- |
    | None | Turns off incident mirroring. |
    | Incoming | Any changes in SentinelOne v2 events (mirroring incoming fields) will be reflected in Cortex XSOAR incidents. |
    | Outgoing | Any changes in Cortex XSOAR incidents will be reflected in SentinelOne v2 events (outgoing mirrored fields). |
    | Incoming And Outgoing | Changes in Cortex XSOAR incidents and SentinelOne v2 events will be reflected in both directions. |

Newly fetched incidents will be mirrored in the chosen direction. However, this selection does not affect existing incidents.

**Important Note:** To ensure the mirroring works as expected, mappers are required, both for incoming and outgoing, to map the expected fields in Cortex XSOAR and SentinelOne v2.

#### Notes added to mirrored UAM alerts

For UAM alerts, outgoing mirroring adds a note to the alert in SentinelOne after a change is sent successfully, the same way notes are added to threats. The note is added only when SentinelOne accepted the change:

| **Change in Cortex XSOAR** | **Note added to the UAM alert** |
| --- | --- |
| The alert status is changed (for example, to *In Progress*). | `XSOAR - Updated the UAM alert status to <status>` |
| The analyst verdict is changed. | `XSOAR - Updated the UAM alert analyst verdict to <verdict>` |
| The *SentinelOne UAM Alert Status* field is changed to *Resolved*. Closing the incident without changing this field does not resolve the alert. | `XSOAR - Marked as resolved`, followed by the closing notes if they are part of the same update. |

- Only these changes are written as notes. Entries added to the War Room are not mirrored, and notes added in SentinelOne are not mirrored into Cortex XSOAR.
- If a note cannot be added, the status or verdict change is still applied, and the failure is written to the integration debug log.
- To add a note manually, use the ***sentinelone-add-uam-alert-note*** command.

### sentinelone-threat-download-from-cloud

***
Download a file associated with the threat from the Cloud (BinaryVault).

#### Base Command

`sentinelone-threat-download-from-cloud`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_id | Please provide the Valid Threat ID. Example: 14629133470822878. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.ID | String | The threat ID. |
| SentinelOne.Threat.Downloadable | Boolean | Whether the file is downloadable. |
| SentinelOne.Threat.ZippedFile | String | Details of the zipped folder. |

### sentinelone-create-bulk-ioc

***
Adds a bulk list of IoCs to the Threat Intelligence database. To use this command, the user must upload a JSON file containing a list of IoC objects(each object represents a single IoC to be created) with the required attributes specified in the sentinelone-create-ioc command.  Relevant for API version 2.1.

#### Base Command

`sentinelone-create-bulk-ioc`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entry_id | Entry ID of uploaded IOCs JSON file. | Required |
| account_ids | List of account IDs to filter by. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.IOC.UUID | String | The IOC UUID. |
| SentinelOne.IOC.Name | String | Threat Intelligence indicator name. |
| SentinelOne.IOC.Source | String | The source of the identified Threat Intelligence indicator. |
| SentinelOne.IOC.Type | String | The type of the Threat Intelligence indicator. |
| SentinelOne.IOC.BatchId | String | The IOC batch ID. |
| SentinelOne.IOC.Creator | String | The IOC creator. |
| SentinelOne.IOC.Scope | String | The IOC scope. |
| SentinelOne.IOC.ScopeId | String | The IOC scope ID. |
| SentinelOne.IOC.ValidUntil | String | Expiration date for the Threat Intelligence indicator. |
| SentinelOne.IOC.Description | String | Description of the Threat Intelligence indicator. |
| SentinelOne.IOC.ExternalId | String | The unique identifier of the indicator as provided by the Threat Intelligence source. |

### sentinelone-run-powerquery

***
Run a PowerQuery, where you can pipe one or many search expressions into a set of commands to transform, manipulate, group, and summarize your data.

#### Base Command

`sentinelone-run-powerquery`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| singularity_xdr_url | Singularity Data Lake XDR URL. | Required |
| singularity_xdr_api_key | A Log Read Access API key. | Required |
| query | The query, in PowerQuery syntax. | Required |
| start_time | Start time for your query. | Optional |
| end_time | End time for your query. | Optional |
| priority | Query execution priority (defaults to "low"). Default is low. | Optional |
| recurring | Optional (defaults to false). When set to true, a materialized view of your query is created. Possible values are: true, false. Default is false. | Optional |
| team_emails | Comma-separated list of account emails to query, enabling Cross Team Search. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.PowerQuery.Results.status | String | The status of the PowerQuery execution. |
| SentinelOne.PowerQuery.Results.matchingEvents | Number | Number of events that match the query's initial filter. |
| SentinelOne.PowerQuery.Results.omittedEvents | Number | Number of events omitted from the final result due to memory limits. |
| SentinelOne.PowerQuery.Results.results | List | A list of result rows returned by the PowerQuery, where each object represents one row \(column:value pairs\). |

### sentinelone-abort-endpoint-scan

***
Abort the endpoint virus scan on provided agent IDs.

#### Base Command

`sentinelone-abort-endpoint-scan`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_ids | A comma-separated list of Agent IDs. Example: 14629133470822878,14627455454652878. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.AgentID | String | The Agent ID. |
| SentinelOne.Agent.Aborted | Boolean | Whether the scan was aborted. |

### sentinelone-threat-analysis

***
Returns threat analysis. Can only be used with API V2.1.

#### Base Command

`sentinelone-threat-analysis`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_id | Threat ID to get the analysis, for example: "2341398296147451190". | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Threat.AgentDetectionInfo | 18 | Agent detection time information. |
| SentinelOne.Threat.AgentRealtimeInfo | 18 | Agent realtime information. |
| SentinelOne.Threat.ThreatInfo | 18 | Threat information. |

### sentinelone-endpoint-fetch-logs

***
Get the Agent and Endpoint logs from Agents for provided agent IDs

#### Base Command

`sentinelone-endpoint-fetch-logs`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| agent_ids | A comma-separated list of Agent IDs. Example: 14629133470822878,14627455454652878. | Required |
| agents_logs | Fetch Agent logs. Possible values are: true, false. Default is true. | Required |
| customer_facing_logs | Fetch customer-facing logs. Possible values are: true, false. Default is false. | Required |
| platform_logs | Actively fetch logs from the relevant platform (Windows, macOS, or Linux). Possible values are: true, false. Default is false. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Agent.Affected | String | Number of affected endpoints. |

### sentinelone-update-uam-alert-verdict

***
Updates the analyst verdict for a group of UAM alerts. Relevant for API version 2.1.

#### Base Command

`sentinelone-update-uam-alert-verdict`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| analyst_verdict | UAM alert analyst verdict. Possible values are: False positive - Benign, False positive - Benign but suspicious, False positive - System error, False positive - Undefined, False positive - User error, True positive - Advanced persistent threat, True positive - Benign, True positive - Benign but suspicious, True positive - Data exfiltration, True positive - Denial of service, True positive - Exploitation tools, True positive - Insider threat, True positive - Malware, True positive - Phishing attack, True positive - Policy violation, True positive - PUA/Adware, True positive - Ransomware, True positive - Unauthorized access, True positive - Undefined, Undefined. | Required |
| alert_ids | A comma-separated list of UAM alert IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.UAMAlert.ID | String | The UAM alert ID. |
| SentinelOne.UAMAlert.Updated | Boolean | Whether the analyst verdict was successfully updated. |
| SentinelOne.UAMAlert.AnalystVerdict | String | Name of the analyst verdict performed on the alerts. |

### sentinelone-update-uam-alert-status

***
Updates the status for a group of UAM alerts. Relevant for API version 2.1.

#### Base Command

`sentinelone-update-uam-alert-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| status | UAM alert status. Possible values are: New, In progress, Resolved. | Required |
| alert_ids | A comma-separated list of UAM alert IDs. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.UAMAlert.ID | String | The UAM alert ID. |
| SentinelOne.UAMAlert.Updated | Boolean | Whether the status was successfully updated. |
| SentinelOne.UAMAlert.Status | String | Name of the status performed on the alerts. |

### sentinelone-add-uam-alert-note

***
Adds a note to a group of UAM alerts. Relevant for API version 2.1.

#### Base Command

`sentinelone-add-uam-alert-note`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_ids | A comma-separated list of UAM alert IDs. | Required |
| note | The note text to add to the UAM alerts. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.UAMAlert.ID | String | The UAM alert ID. |
| SentinelOne.UAMAlert.Note | String | The note that was added to the UAM alert. |
| SentinelOne.UAMAlert.Updated | Boolean | Whether the note was successfully added. |
| SentinelOne.UAMAlert.Error | String | The reason the note was not added. Returned only when the note was not added. |

#### Command example

```!sentinelone-add-uam-alert-note alert_ids=00000000-0000-0000-0000-000000000001 note="Investigated, confirmed as a false positive."```

#### Context Example

```json
{
    "SentinelOne": {
        "UAMAlert": [
            {
                "ID": "00000000-0000-0000-0000-000000000001",
                "Note": "Investigated, confirmed as a false positive.",
                "Updated": true
            }
        ]
    }
}
```

#### Human Readable Output

>### Sentinel One - Add UAM Alerts Note
>
>Total of 1 out of 1 UAM alerts were updated with the note successfully.
>
>|ID|Note|Updated|
>|---|---|---|
>| 00000000-0000-0000-0000-000000000001 | Investigated, confirmed as a false positive. | true |

### sentinelone-export-threat-events

***
Exports the threat's events as a JSON File.  Relevant for API version 2.1.

#### Base Command

`sentinelone-export-threat-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_id | Please provide the Valid Threat ID. Example: 14629133470822878. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Export.Events.ThreatId | String | The threat ID. |
| SentinelOne.Export.Events.Filename | String | The name of the file containing the Events. |

### sentinelone-export-full-threat-timeline

***
Exports the threat's full timeline as a JSON File. Relevant for API version 2.1.

#### Base Command

`sentinelone-export-full-threat-timeline`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| threat_id | Please provide the Valid Threat ID. Example: 14629133470822878. | Required |
| limit | The max number of timeline entries to return, default is 5000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.Export.Timeline.ThreatId | String | The threat ID. |
| SentinelOne.Export.Timeline.Filename | String | The name of the file containing the Timeline. |

### sentinelone-get-unified-exclusions

***
Lists all unified exclusions that match the specified input filter. Relevant for API version 2.1.

#### Base Command

`sentinelone-get-unified-exclusions`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ids | A comma-separated list of exclusion IDs to filter by, for example: "225494730938493804,225494730938493915". | Optional |
| account_ids | A comma-separated list of Account IDs to filter by, for example: "225494730938493804,225494730938493915". | Optional |
| site_ids | A comma-separated list of Site IDs to filter by, for example: "225494730938493804,225494730938493915". | Optional |
| os_types | A comma-separated list of OS types to filter by. Possible values are: windows, windows_legacy, macos, linux. | Optional |
| mode_type | A comma-separated list of exclusion mode types to filter by. Possible values are: suppression, agent_interoperability, binary_vault, endpoint, all. | Optional |
| value_contains | The free-text filter by exclusion value. | Optional |
| exclusion_name_contains | The free-text filter by exclusion name. | Optional |
| include_children | Whether to return exclusions from children scope levels. Default is false. | Optional |
| include_parents | Whether to return exclusions from parent scope levels. Default is false. | Optional |
| tenant | Whether to filter for tenant scope only. | Optional |
| limit | The maximum number of items to return (1-1000). Default is 10. | Optional |
| cursor | The cursor position returned by the last request, used to paginate beyond 1000 items. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.UnifiedExclusions.ID | String | The exclusion item ID. |
| SentinelOne.UnifiedExclusions.Name | String | The exclusion item name. |
| SentinelOne.UnifiedExclusions.Type | String | The exclusion type. |
| SentinelOne.UnifiedExclusions.Value | String | The value of the exclusion item. |
| SentinelOne.UnifiedExclusions.OsType | String | The operating system type of the exclusion item. |
| SentinelOne.UnifiedExclusions.ModeType | String | The exclusion mode type. |
| SentinelOne.UnifiedExclusions.Description | String | The description of the exclusion item. |
| SentinelOne.UnifiedExclusions.Source | String | The source of the exclusion item. |
| SentinelOne.UnifiedExclusions.CreatedAt | Date | The timestamp when the exclusion item was created, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.UnifiedExclusions.UpdatedAt | Date | The timestamp when the exclusion item was last updated, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.UnifiedExclusions.UserName | String | The username of the user who created the exclusion item. |
| SentinelOne.UnifiedExclusions.ThreatType | String | The threat type associated with the exclusion item. |
| SentinelOne.UnifiedExclusions.Engines | String | The engines associated with the exclusion item. |

### sentinelone-create-unified-exclusion

***
Creates a new unified exclusion using a type and value (e.g. path, hash, certificate). Relevant for API version 2.1.

#### Base Command

`sentinelone-create-unified-exclusion`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| exclusion_name | The name of the exclusion item. | Required |
| os_type | The operating system type. Possible values are: windows, windows_legacy, macos, linux. | Required |
| mode_type | The exclusion mode type. Possible values are: suppression, agent_interoperability, binary_vault, all. | Required |
| exclusion_type | The exclusion type that determines how the value is interpreted. Possible values are: file_type, path, white_hash, certificate, browser. | Required |
| value | The exclusion value, for example a file path or hash. | Optional |
| scope_level | The scope level for the exclusion. Possible values are: group, site, account, tenant. | Required |
| scope_level_id | The ID of the scope (group, site, or account). Not required when scope_level is tenant. | Optional |
| reason | The reason for creating the exclusion. Possible values are: performance_issue, false_positive, other. | Required |
| description | The description of the exclusion item. | Optional |
| threat_type | The threat type associated with the exclusion, for example "EDR". | Required |
| engines | The engine associated with the exclusion, for example "suppress". | Optional |
| path_exclusion_type | The path exclusion type. Applies to path exclusions only. Possible values are: file, folder, subfolder. | Optional |
| sha256_value | The SHA-256 value associated with the exclusion. | Optional |
| child_process | Whether the exclusion applies to child processes. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.UnifiedExclusions.ID | String | The created exclusion item ID. |
| SentinelOne.UnifiedExclusions.Name | String | The exclusion item name. |
| SentinelOne.UnifiedExclusions.Type | String | The exclusion type (e.g. path, white_hash). |
| SentinelOne.UnifiedExclusions.Value | String | The exclusion value. |
| SentinelOne.UnifiedExclusions.ModeType | String | The exclusion mode type (e.g. suppression). |
| SentinelOne.UnifiedExclusions.OsType | String | The operating system type of the exclusion item. |
| SentinelOne.UnifiedExclusions.Description | String | The description of the exclusion item. |
| SentinelOne.UnifiedExclusions.ThreatType | String | The threat type associated with the exclusion item. |
| SentinelOne.UnifiedExclusions.Engines | String | The engine associated with the exclusion item. |
| SentinelOne.UnifiedExclusions.PathExclusionType | String | The path exclusion type (e.g. file, folder). |
| SentinelOne.UnifiedExclusions.Sha256Value | String | The SHA-256 value associated with the exclusion item. |
| SentinelOne.UnifiedExclusions.Source | String | The source of the exclusion item. |
| SentinelOne.UnifiedExclusions.ScopeName | String | The scope name of the exclusion item. |
| SentinelOne.UnifiedExclusions.ScopePath | String | The full scope path of the exclusion item. |
| SentinelOne.UnifiedExclusions.CreatedAt | Date | The timestamp when the exclusion item was created, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.UnifiedExclusions.UpdatedAt | Date | The timestamp when the exclusion item was last updated, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.UnifiedExclusions.UserName | String | The username of the user who created the exclusion item. |

### sentinelone-delete-unified-exclusions

***
Deletes unified exclusion items by their IDs and types. Relevant for API version 2.1.

#### Base Command

`sentinelone-delete-unified-exclusions`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ids | A comma-separated list of unified exclusion IDs to delete, for example: "225494730938493804,225494730938493915". | Required |
| exclusion_types | A comma-separated list of exclusion types corresponding to each ID (must match the order of ids). Possible values are: browser, certificate, commandline, container_native, file_type, idr, path, white_hash. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.UnifiedExclusions.Deleted.Affected | Number | The number of exclusion items successfully deleted. |

### sentinelone-get-alert-with-raw-indicators

***
Retrieves a UAM alert enriched with raw SDL event indicators using the v2.1 unifiedalerts GraphQL endpoint. Relevant for API version 2.1.

#### Base Command

`sentinelone-get-alert-with-raw-indicators`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | The alert ID to retrieve raw indicators for. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.AlertWithRawIndicators.ID | String | The alert ID. |
| SentinelOne.AlertWithRawIndicators.Name | String | The alert name. |
| SentinelOne.AlertWithRawIndicators.Severity | String | The alert severity. |
| SentinelOne.AlertWithRawIndicators.Classification | String | The alert classification. |
| SentinelOne.AlertWithRawIndicators.Description | String | The alert description. |
| SentinelOne.AlertWithRawIndicators.Status | String | The alert status. |
| SentinelOne.AlertWithRawIndicators.AnalystVerdict | String | The analyst verdict for the alert. |
| SentinelOne.AlertWithRawIndicators.ConfidenceLevel | String | The confidence level of the alert. |
| SentinelOne.AlertWithRawIndicators.PrimaryIndicatorType | String | The primary indicator type of the alert. |
| SentinelOne.AlertWithRawIndicators.Result | String | The mitigation result of the alert. |
| SentinelOne.AlertWithRawIndicators.StorylineId | String | The storyline ID associated with the alert. |
| SentinelOne.AlertWithRawIndicators.AttackSurfaces | String | The attack surfaces of the alert. |
| SentinelOne.AlertWithRawIndicators.CreatedAt | Date | The timestamp when the alert was created, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.AlertWithRawIndicators.DetectedAt | Date | The timestamp when the alert was detected, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.AlertWithRawIndicators.FirstSeenAt | Date | The timestamp when the alert was first seen, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.AlertWithRawIndicators.LastSeenAt | Date | The timestamp when the alert was last seen, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.AlertWithRawIndicators.UpdatedAt | Date | The timestamp when the alert was last updated, in ISO 8601 format \(e.g., 2024-01-15T12:34:56Z\). |
| SentinelOne.AlertWithRawIndicators.ExternalId | String | The external ID of the alert. |
| SentinelOne.AlertWithRawIndicators.Indicators | Unknown | List of structured indicators associated with the alert. |
| SentinelOne.AlertWithRawIndicators.RawIndicators | Unknown | List of raw SDL telemetry events that triggered the alert indicators. |
| SentinelOne.AlertWithRawIndicators.RawData | Unknown | Full OCSF-formatted raw data object for the alert. |
| SentinelOne.AlertWithRawIndicators.EventSearchParams | Unknown | Pre-built Power Query search parameters for Deep Visibility investigation. |
| SentinelOne.AlertWithRawIndicators.Asset | Unknown | Asset information for the endpoint associated with the alert. |
| SentinelOne.AlertWithRawIndicators.DetectionSource | Unknown | Detection source product and vendor information. |
| SentinelOne.AlertWithRawIndicators.Process | Unknown | Process information associated with the alert. |
| SentinelOne.AlertWithRawIndicators.Observables | Unknown | Observable indicators such as process name or IP associated with the alert. |
| SentinelOne.AlertWithRawIndicators.DetectionTime | Unknown | Scope information at the time of detection. |

### sentinelone-create-firewall-rule

***
Creates a Firewall Control rule that allows or blocks network traffic on endpoints in the specified scope. Relevant for API version 2.1.

#### Base Command

`sentinelone-create-firewall-rule`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| name | The name of the firewall rule. | Required |
| action | The action the agent takes on traffic that matches the rule. Possible values are: Allow, Block. | Required |
| status | The rule status. Possible values are: Enabled, Disabled. | Required |
| direction | The traffic direction the rule applies to. Possible values are: any, inbound, outbound. | Optional |
| os_types | A comma-separated list of OS types for the rule. Possible values are: linux, windows, macos, windows_legacy. | Optional |
| protocol | The network protocol for the rule. | Optional |
| remote_host_type | The type of remote host to match. Use 'addresses' for IP addresses and 'fqdn' for domains/FQDNs. Possible values are: any, cidr, range, addresses, fqdn. | Optional |
| remote_host_values | A comma-separated list of remote host values. | Optional |
| local_host_type | The type of local host to match. Possible values are: any, cidr, range, addresses, fqdn. | Optional |
| local_host_values | A comma-separated list of local host values. | Optional |
| remote_port_type | The type of remote ports to match. Possible values are: any, ports, range. | Optional |
| remote_port_values | A comma-separated list of remote port numbers (integers between 0 and 65535). | Optional |
| local_port_type | The type of local ports to match. Possible values are: any, ports, range. | Optional |
| local_port_values | A comma-separated list of local port numbers (integers between 0 and 65535). | Optional |
| application_type | The type of application for the rule. Possible values are: any, path, sha1, system. | Optional |
| application_values | A comma-separated list of application values. | Optional |
| location_type | The location type for the rule. Possible values are: all, specific, fallback. | Optional |
| location_ids | A comma-separated list of location IDs (applicable when location_type is 'specific'). | Optional |
| description | The description of the firewall rule. | Optional |
| tag_ids | A comma-separated list of tag IDs to link to this firewall rule. | Optional |
| tenant | Whether to apply the rule at the tenant (global) scope. Can't be combined with account_ids, site_ids, or group_ids. Possible values are: true, false. | Optional |
| account_ids | A comma-separated list of account IDs to scope the firewall rule to. | Optional |
| site_ids | A comma-separated list of site IDs to scope the firewall rule to. | Optional |
| group_ids | A comma-separated list of group IDs to scope the firewall rule to. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.FirewallRule.Created.ID | String | The ID of the firewall rule. |
| SentinelOne.FirewallRule.Created.Name | String | The name of the firewall rule. |
| SentinelOne.FirewallRule.Created.Action | String | The rule action. |
| SentinelOne.FirewallRule.Created.Status | String | The status of the rule. |
| SentinelOne.FirewallRule.Created.Direction | String | The direction of the firewall rule. |
| SentinelOne.FirewallRule.Created.OsType | String | The primary OS type of the rule. |
| SentinelOne.FirewallRule.Created.OsTypes | Unknown | The list of OS types for the rule. |
| SentinelOne.FirewallRule.Created.Protocol | String | The protocol of the firewall rule. |
| SentinelOne.FirewallRule.Created.RemoteHost | Unknown | The first remote host in the rule. |
| SentinelOne.FirewallRule.Created.RemoteHosts | Unknown | The list of remote hosts in the rule. |
| SentinelOne.FirewallRule.Created.LocalHost | Unknown | The local host of the rule. |
| SentinelOne.FirewallRule.Created.RemotePort | Unknown | The remote ports of the rule. |
| SentinelOne.FirewallRule.Created.LocalPort | Unknown | The local ports of the rule. |
| SentinelOne.FirewallRule.Created.Application | Unknown | The application of the rule. |
| SentinelOne.FirewallRule.Created.Location | Unknown | The location associated with the rule. |
| SentinelOne.FirewallRule.Created.Scope | String | The scope of the rule. |
| SentinelOne.FirewallRule.Created.ScopeId | String | The group, site, or account ID depending on the scope. |
| SentinelOne.FirewallRule.Created.Order | Number | The position of the rule in the list of rules. |
| SentinelOne.FirewallRule.Created.Editable | Boolean | Whether the rule can be modified at this scope level. |
| SentinelOne.FirewallRule.Created.Creator | String | The full name of the user who created the rule. |
| SentinelOne.FirewallRule.Created.CreatorId | String | The ID of the user who created the rule. |
| SentinelOne.FirewallRule.Created.CreatedAt | Date | The date and time of rule creation. |
| SentinelOne.FirewallRule.Created.UpdatedAt | Date | The date and time of the last update. |
| SentinelOne.FirewallRule.Created.Description | String | The description of the firewall rule. |
| SentinelOne.FirewallRule.Created.RuleCategory | String | The rule category. |
| SentinelOne.FirewallRule.Created.TagIds | Unknown | The list of tag IDs linked to this rule. |
| SentinelOne.FirewallRule.Created.TagNames | Unknown | The list of tag names linked to this rule. |
| SentinelOne.FirewallRule.Created.Tags | Unknown | The list of tag objects linked to this rule. |
| SentinelOne.FirewallRule.Created.ProductId | String | The product identifier. |

#### Command example

```!sentinelone-create-firewall-rule name="Block-Outbound-Example" action=Block status=Enabled direction=outbound os_types=windows,linux protocol=any remote_host_type=addresses remote_host_values=1.1.1.1 site_ids=1111111111111111111 description="Example firewall rule"```

#### Context Example

```json
{
    "SentinelOne": {
        "FirewallRule": {
            "Created": {
                "Action": "Block",
                "Application": null,
                "CreatedAt": "2024-01-01T00:00:00.000000Z",
                "Creator": "Example User (user@example.com)",
                "CreatorId": "2222222222222222222",
                "Description": "Example firewall rule",
                "Direction": "outbound",
                "Editable": true,
                "ID": "1234567890123456789",
                "LocalHost": null,
                "LocalPort": null,
                "Location": null,
                "Name": "Block-Outbound-Example",
                "Order": 1,
                "OsType": "windows",
                "OsTypes": [
                    "windows",
                    "linux"
                ],
                "ProductId": null,
                "Protocol": "any",
                "RemoteHost": null,
                "RemoteHosts": [
                    {
                        "type": "addresses",
                        "values": [
                            "1.1.1.1"
                        ]
                    }
                ],
                "RemotePort": null,
                "RuleCategory": "firewall",
                "Scope": "site",
                "ScopeId": "1111111111111111111",
                "Status": "Enabled",
                "TagIds": null,
                "TagNames": null,
                "Tags": null,
                "UpdatedAt": "2024-01-01T00:00:00.000000Z"
            }
        }
    }
}
```

#### Human Readable Output

>### Sentinel One - Create Firewall Rule
>
>|Action|Created At|Creator|Creator Id|Description|Direction|Editable|ID|Name|Order|Os Type|Os Types|Protocol|Remote Hosts|Rule Category|Scope|Scope Id|Status|Updated At|
>|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
>| Block | 2024-01-01T00:00:00.000000Z | Example User (user@example.com) | 2222222222222222222 | Example firewall rule | outbound | true | 1234567890123456789 | Block-Outbound-Example | 1 | windows | windows,<br>linux | any | {'type': 'addresses', 'values': ['1.1.1.1']} | firewall | site | 1111111111111111111 | Enabled | 2024-01-01T00:00:00.000000Z |

### sentinelone-delete-firewall-rule

***
Deletes Firewall Control rules that match the specified filters. Relevant for API version 2.1. Warning: all filters are combined, and every rule in the selected scope that matches them is deleted. Broad filters (for example, tenant=true with only scopes=global, or statuses without ids) can delete many or all rules in the scope. To delete specific rules, use the ids argument.

#### Base Command

`sentinelone-delete-firewall-rule`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| ids | A comma-separated list of firewall rule IDs to filter by. | Optional |
| account_ids | A comma-separated list of account IDs to filter by. | Optional |
| site_ids | A comma-separated list of site IDs to filter by. | Optional |
| group_ids | A comma-separated list of group IDs to filter by. | Optional |
| tenant | Whether to apply the request at the tenant (global) scope. Possible values are: true, false. | Optional |
| query | Free-text search on name, tag, application, or protocol. | Optional |
| scopes | A comma-separated list of scopes to filter firewall rules by. Possible values are: global, account, group, site. | Optional |
| applications | A comma-separated list of applications to filter firewall rules by. | Optional |
| name | The exact rule name to filter firewall rules by. | Optional |
| protocols | A comma-separated list of protocols to filter firewall rules by. | Optional |
| os_types | A comma-separated list of OS types to filter firewall rules by. Possible values are: linux, windows, macos, windows_legacy. | Optional |
| directions | A comma-separated list of directions to filter firewall rules by. Possible values are: any, inbound, outbound. | Optional |
| actions | A comma-separated list of actions to filter firewall rules by. Possible values are: Allow, Block. | Optional |
| statuses | A comma-separated list of statuses to filter firewall rules by. Possible values are: Enabled, Disabled. | Optional |
| created_at_lt | Filter firewall rules created before this timestamp. Only ISO 8601 timestamps are supported (e.g., 2018-02-27T04:49:26.257525Z). | Optional |
| created_at_gt | Filter firewall rules created after this timestamp. Only ISO 8601 timestamps are supported (e.g., 2018-02-27T04:49:26.257525Z). | Optional |
| created_at_lte | Filter firewall rules created before or at this timestamp. Only ISO 8601 timestamps are supported (e.g., 2018-02-27T04:49:26.257525Z). | Optional |
| created_at_gte | Filter firewall rules created after or at this timestamp. Only ISO 8601 timestamps are supported (e.g., 2018-02-27T04:49:26.257525Z). | Optional |
| created_at_between | Filter firewall rules created within this range of epoch milliseconds (inclusive), for example: "1514978764288-1514978999999". | Optional |
| location_ids | A comma-separated list of associated location IDs to filter by. | Optional |
| tag_ids | A comma-separated list of associated tag IDs to filter by. | Optional |
| name_contains | Filter firewall rules whose name contains this value (partial, substring match). Supports multiple comma-separated values. Note: all matching rules will be deleted, which may include multiple rules. | Optional |
| tag_name_contains | Filter firewall rules whose tag name contains this value (partial, substring match). Supports multiple comma-separated values. Note: all matching rules will be deleted, which may include multiple rules. | Optional |
| application_contains | Filter firewall rules whose application contains this value (partial, substring match). Supports multiple comma-separated values. Note: all matching rules will be deleted, which may include multiple rules. | Optional |
| protocol_contains | Filter firewall rules whose protocol contains this value (partial, substring match). Supports multiple comma-separated values. Note: all matching rules will be deleted, which may include multiple rules. | Optional |
| service_contains | Filter firewall rules whose service contains this value (partial, substring match). Supports multiple comma-separated values. Note: all matching rules will be deleted, which may include multiple rules. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| SentinelOne.FirewallRule.Deleted.Affected | Number | The number of firewall rules successfully deleted. |

#### Command example

```!sentinelone-delete-firewall-rule ids=1234567890123456789,1234567890123456790 site_ids=1111111111111111111```

#### Context Example

```json
{
    "SentinelOne": {
        "FirewallRule": {
            "Deleted": {
                "Affected": 2
            }
        }
    }
}
```

#### Human Readable Output

>Sentinel One - Deleted 2 firewall rule(s).
