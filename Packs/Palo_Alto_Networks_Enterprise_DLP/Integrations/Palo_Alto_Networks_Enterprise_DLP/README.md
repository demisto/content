Palo Alto Networks Enterprise DLP discovers and protects company data across every data channel and repository. Integrated Enterprise DLP enables data protection and compliance everywhere without complexity.
This integration was integrated and tested with version 2.0 of Palo Alto Networks Enterprise DLP.

**Note**:
Incidents are fetched from every control point the tenant can see. Use the *DLP Channels* parameter to narrow the fetch to specific control points.

**Note**:
Starting from version 2.4.0, incidents are fetched from the Enterprise DLP v4 incident inventory API (`/v4/api/incidents`). This API returns a summary of each incident, so fetched incidents contain fewer attributes than the previous incident notifications API returned:

- The *PAN DLP Tenant ID* and *File SHA256* incident fields are no longer populated. The file SHA-256 is still available from the Enterprise DLP incident details API as `asset_hash`.
- The *PAN DLP Previous Feedback* incident field now holds the feedback status of the fetched incident itself, as an enum value such as `PENDING_RESPONSE`, instead of the feedback given on an earlier incident with the same report and user. The conditions that check this field in the *DLP Incident Feedback Loop* and *DLP - Get User Feedback* playbooks no longer match.
- The *PAN DLP Incident Region* incident field holds the region where the incident was created. `SG`, `FR` and `CH` replace the previous `AP`, `PAR` and `SUI` values.
- The `tenantId`, `checksum`, `appId`, `scanDate`, `updatedAt`, `committedAt`, `resolutionStatus`, `direction`, `url`, `confidenceLevel`, policy, `fileSize`, `priority`, `incidentNotes`, `reasonForAction` and peripheral keys are no longer included in the incident raw JSON. `incidentDetails` contains only the severity header and the application name, so the file, device and content decoder details, and the username, URL, destination IP and firewall version headers, are no longer included.
- `source` holds the control point in upper case, `createdAt` is in ISO 8601 format, `dataProfileId` is a string and `userId` is `N/A` when the user is unknown.

If you use any of these attributes in a custom mapper, layout or playbook, update it. You can still view these attributes in the incident details in Strata Cloud Manager.

### Setup

Go to the `Settings` tab on the DLP web interface.
Choose `Alerts` on the left menu. Follow all the steps under `Setup Instructions`.
Make sure the toggle at the bottom is switched on.

## Configure Palo Alto Networks Enterprise DLP in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | Default value is https://api.dlp.paloaltonetworks.com/v1/ | False |
| Authentication URL | Default value is https://auth.apps.paloaltonetworks.com/auth/v1/oauth2/access_token | False |
| Access Token | Access token generated in the Enterprise DLP UI | True |
| Refresh Token | Refresh token generated in the Enterprise DLP UI | True |
| Trust any certificate (not secure) |  | False |
| Use system proxy settings |  | False |
| Fetch incidents |  | False |
| Maximum number of incidents per fetch | Default value is 50. | False |
| First fetch timestamp | First fetch timestamp (&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days). Default value is 60 minutes. | False |
| Fetch Lookback Window (minutes) | The number of minutes to look back during each fetch to capture late-indexed incidents. Default value is 0. | False |
| DLP Regions | The regions to fetch incidents from. When empty, incidents are fetched from every region the tenant can see. Possible values: `US` (United States), `EU` (European Union), `SG` (Singapore), `UK` (United Kingdom), `CA` (Canada), `AU` (Australia), `IN` (India), `JP` (Japan), `BR` (Brazil), `FR` (France), `CH` (Switzerland), `SA` (Saudi Arabia). | False |
| DLP Channels | The control points to fetch incidents from. Possible values: `NGFW`, `PRISMA_ACCESS`, `PRISMA_ACCESS_BROWSER`, `ENDPOINT_DLP`, `SAAS_API`, `EMAIL_DLP`. When empty, incidents are fetched from every channel. | False |
| DLP Severities | The severities to fetch. Possible values: `Critical`, `High`, `Medium`, `Low`, `Informational`. The severity is stored as a number, so the selected value is translated before the query is sent - `Critical` becomes `5` and `Informational` becomes `1`. When empty, incidents of every severity are fetched. | False |
| DLP Incident Statuses | The incident statuses to fetch. Possible values: `New`, `open`, `under_investigation`, `closed`. When empty, incidents of every status are fetched. | False |
| DLP Priorities | The priorities to fetch. Possible values: `P1`, `P2`, `P3`, `P4`, `P5`. When empty, incidents of every priority are fetched. | False |
| DLP Data Profile IDs | A comma-separated list of data profile IDs to fetch incidents for. These are numeric IDs, not profile names - a profile name matches nothing. When empty, incidents for every data profile are fetched. | False |
| DLP Data Pattern IDs | A comma-separated list of data pattern IDs to fetch incidents for. These are numeric IDs, not pattern names - a pattern name matches nothing. When empty, incidents for every data pattern are fetched. | False |
| DLP Incident Tags | A comma-separated list of incident tags to fetch. When empty, incidents are fetched regardless of their tags. | False |
| DLP Report IDs | A comma-separated list of report IDs to fetch incidents for. When empty, incidents are fetched regardless of their report ID. | False |
| DLP URL Domains | A comma-separated list of URL domains to fetch incidents for, for example "drive.google.com". When empty, incidents are fetched regardless of their URL. | False |
| DLP Assets | A comma-separated list of asset names to fetch incidents for, for example a file name. When empty, incidents are fetched regardless of their asset name. | False |
| DLP Actions | The actions taken on the incident to fetch. Possible values: `alert`, `block`, `allow`. When empty, incidents are fetched regardless of the action taken. | False |
| DLP Policy Types | The policy types to fetch. Possible values: `Data in Motion`, `Data at Rest`, `Peripheral Control`. When empty, incidents of every policy type are fetched. | False |
| DLP Sub Policy Types | A comma-separated list of sub policy types to fetch. When empty, incidents are fetched regardless of their sub policy type. | False |
| Data profiles to allow exemption | A comma-separated list of data profile names to request an exemption. Use "\*" to allow everything. | False |
| Bot Message | The message to send to the user to ask for feedback. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### pan-dlp-get-report

***
Fetches DLP reports associated with a report ID.

#### Base Command

`pan-dlp-get-report`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| report_id | DLP report ID. | Required |
| fetch_snippets | If True, includes snippets with the reports. Possible values are: true, false. Default is false. | Optional |
| service_name | The DLP service that the report belongs to. Determines which backend the report is retrieved from. When empty, the request does not specify a service and the server retrieves the report from Prisma Access. Possible values are: ngfw, prisma-access, prisma-saas, prisma-access-browser, endpoint-dlp. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DLP.Report.DataProfile | unknown | The data profile name. |
| DLP.Report.DataPatternMatches.DataPatternName | unknown | The DLP data pattern name. |
| DLP.Report.DataPatternMatches.Detections | unknown | The DLP detection snippets. |
| DLP.Report.DataPatternMatches.HighConfidenceFrequency | unknown | The number of high confidence occurrences. |
| DLP.Report.DataPatternMatches.MediumConfidenceFrequency | unknown | The number of medium confidence occurrences. |
| DLP.Report.DataPatternMatches.LowConfidenceFrequency | unknown | The number of low confidence occurrences. |
| DLP.Report.DataPatternMatches.MatchedConfidenceLevel | String | The matched confidence level of the data pattern \(e.g., "high", "medium", "low"\). Only present for patterns that matched. |
| DLP.Report.DataProfiles.Name | String | The name of the data profile. |
| DLP.Report.DataProfiles.Id | Number | The ID of the data profile. |
| DLP.Report.DataProfiles.Version | Number | The version of the data profile. |
| DLP.Report.DataProfiles.IsTriggered | Boolean | Whether the data profile was triggered. |
| DLP.Report.DataProfiles.DataPatterns.Id | String | The data pattern ID within the profile. |
| DLP.Report.DataProfiles.DataPatterns.IsMatched | Boolean | Whether the data pattern matched. |
| DLP.Report.DataProfiles.DataPatterns.ConfidenceLevel | String | The confidence level configured for the pattern. |
| DLP.Report.DataProfiles.DataPatterns.OccurrenceCount | Number | The number of occurrences detected. |
| DLP.Report.DataProfiles.DataPatterns.OccurrenceOperatorType | String | The occurrence operator type \(e.g., "more_than_equal_to", "between"\). |
| DLP.Report.DataProfiles.DataPatterns.OccurrenceLow | Number | The low bound for "between" operator type. |
| DLP.Report.DataProfiles.DataPatterns.OccurrenceHigh | Number | The high bound for "between" operator type. |

#### Command example

```!pan-dlp-get-report report_id=3165792284 service_name=prisma-saas```

#### Human Readable Output

>### DLP Report for profile: Sample-Data-Profile
>
>|DataPatternName|ConfidenceFrequency|MatchedConfidenceLevel|
>|---|---|---|
>| National Id - US Social Security Number - SSN | Low: 30<br>Medium: 0<br>High: 30 | high |
>| Credit Card Number | Low: 30<br>Medium: 30<br>High: 30 | high |

### pan-dlp-update-incident

***
Updates a DLP incident with user feedback.

#### Base Command

`pan-dlp-update-incident`

#### Input

| **Argument Name** | **Description**                                                                                                                                                                                                           | **Required** |
| --- |---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------| --- |
| incident_id | The ID of the incident to update.                                                                                                                                                                                         | Required |
| feedback | The user feedback. Possible values are: PENDING_RESPONSE, CONFIRMED_SENSITIVE, CONFIRMED_FALSE_POSITIVE, EXCEPTION_REQUESTED, EXCEPTION_GRANTED, EXCEPTION_NOT_REQUESTED, OPERATIONAL_ERROR, SEND_NOTIFICATION_FAILURE, EXCEPTION_DENIED. | Required |
| user_id | The ID of the user the feedback is collected from.                                                                                                                                                                        | Required |
| region | The region where the incident originated (the PAN DLP Incident Region incident field). | Optional |
| report_id | The DLP report ID, needed only for granting exemptions.                                                                                                                                                                   | Optional |
| dlp_channel | The DLP channel of the incident (the PAN DLP Channel incident field), for example ngfw. When not provided, the channel of the incident the command runs in is used. | Optional |
| error_details | Error details if status is SEND_NOTIFICATION_FAILURE.                                                                                                                                                                     | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| IncidentUpdate.feedback | String | The feedback that was saved. Not available for "EXCEPTION_GRANTED". |
| IncidentUpdate.success | boolean | Whether the update was successful. Not available for "EXCEPTION_GRANTED". |
| Exemption.feedback | string | The feedback that was saved, only available for "EXCEPTION_GRANTED". |
| Exemption.success | boolean | Whether the exemption was granted, only available for "EXCEPTION_GRANTED". |
| Exemption.duration | string | The exemption duration, for example "30 minutes" or "2.0 hours", only available for "EXCEPTION_GRANTED". |

### pan-dlp-get-incident-details

***
Gets the full details of a DLP incident, including the user, URL, source and destination IP addresses, asset, device, data profiles and data patterns. The incident fetch does not return these fields.

#### Base Command

`pan-dlp-get-incident-details`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| incident_id | The DLP incident ID, for example the PAN DLP Incident ID incident field. | Required |
| polling | Whether to keep polling until the incident details are ready. Possible values are: true, false. Default is true. | Optional |
| interval_in_seconds | The number of seconds to wait between polls. Default is 30. | Optional |
| timeout_in_seconds | The maximum number of seconds to poll before timing out. Default is 600. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DLP.Incident.id | String | The incident ID. |
| DLP.Incident.status | String | The incident status, for example New. |
| DLP.Incident.severity | String | The incident severity, returned as a numeric string from 1 (Informational) to 5 (Critical). |
| DLP.Incident.action | String | The action taken on the traffic, for example block. |
| DLP.Incident.control_point | String | The channel (control point) that reported the incident, for example NGFW. |
| DLP.Incident.user_email | String | The user email address. |
| DLP.Incident.user_name | String | The user name. |
| DLP.Incident.user_department | String | The user department. |
| DLP.Incident.user_manager | String | The user's manager. |
| DLP.Incident.url | String | The URL involved in the incident. |
| DLP.Incident.source | String | The source IP address of the traffic. |
| DLP.Incident.destination | String | The destination IP address of the traffic. This differs from the incident list used by the fetch, where destination holds the application name. |
| DLP.Incident.asset_name | String | The asset (file) name. |
| DLP.Incident.data_profiles.name | String | The data profile name. |
| DLP.Incident.data_profiles.id | String | The data profile ID. |
| DLP.Incident.data_profiles.version | Unknown | The data profile version, returned as a number or a string. |
| DLP.Incident.data_profiles.is_parent | Boolean | Whether the data profile is a parent profile. |
| DLP.Incident.tsg_id | String | The tenant service group ID. |
| DLP.Incident.created_date | Number | The incident creation time, in epoch microseconds. |
| DLP.Incident.modified_date | Number | The incident last modification time, in epoch microseconds. |
| DLP.Incident.report_date | Number | The report time, in epoch microseconds. |
| DLP.Incident.report_id | String | The DLP report ID. |
| DLP.Incident.direction | String | The traffic direction, for example upload. |
| DLP.Incident.source_region | String | The region the incident originated in. |
| DLP.Incident.priority | String | The incident priority. |
| DLP.Incident.reason_for_action | String | The reason for the action taken. |
| DLP.Incident.exposure | String | The asset exposure. |
| DLP.Incident.exposure_details | Unknown | The asset exposure details. |
| DLP.Incident.assigned_to | String | The ID of the user the incident is assigned to. |
| DLP.Incident.assignee_name | String | The name of the user the incident is assigned to. |
| DLP.Incident.assignee_email | String | The email address of the user the incident is assigned to. |
| DLP.Incident.resolved_by | String | The user who resolved the incident. |
| DLP.Incident.notes | Unknown | The incident notes. |
| DLP.Incident.tag | Unknown | The incident tags. |
| DLP.Incident.user_id | String | The user ID. |
| DLP.Incident.user_location | String | The user location. |
| DLP.Incident.asset_id | String | The asset ID. |
| DLP.Incident.asset_hash | String | The asset SHA-256 hash. |
| DLP.Incident.asset_size | Unknown | The asset size in bytes, returned as a number or a string. |
| DLP.Incident.asset_risk | Unknown | The asset risk. |
| DLP.Incident.app_id | String | The application ID. |
| DLP.Incident.app_type | String | The application type, for example web-browsing. |
| DLP.Incident.app_instance_id | String | The application instance ID. |
| DLP.Incident.app_tags | Unknown | The application tags. |
| DLP.Incident.data_patterns.id | String | The data pattern ID. |
| DLP.Incident.data_patterns.name | String | The data pattern name. |
| DLP.Incident.data_patterns.type | String | The data pattern type, for example predefined. |
| DLP.Incident.data_patterns.technique | String | The detection technique, for example file_property. |
| DLP.Incident.data_patterns.version | Number | The data pattern version. |
| DLP.Incident.data_patterns.high_confidence_frequency | Number | The number of high confidence occurrences. |
| DLP.Incident.data_patterns.medium_confidence_frequency | Number | The number of medium confidence occurrences. |
| DLP.Incident.data_patterns.low_confidence_frequency | Number | The number of low confidence occurrences. |
| DLP.Incident.data_patterns.total_detection_frequency | Number | The total number of detections. |
| DLP.Incident.data_patterns.detection_frequency | Number | The number of detections. |
| DLP.Incident.data_patterns.strict_detection_frequency | Number | The number of strict detections. |
| DLP.Incident.data_patterns.total_strict_detection_frequency | Number | The total number of strict detections. |
| DLP.Incident.data_patterns.unique_high_confidence_frequency | Number | The number of unique high confidence occurrences. |
| DLP.Incident.data_patterns.unique_medium_confidence_frequency | Number | The number of unique medium confidence occurrences. |
| DLP.Incident.data_patterns.unique_low_confidence_frequency | Number | The number of unique low confidence occurrences. |
| DLP.Incident.data_patterns.weighted_frequency | Number | The weighted detection frequency. |
| DLP.Incident.data_patterns.category_score | Number | The data pattern category score. |
| DLP.Incident.data_patterns.sub_category_score | Number | The data pattern sub-category score. |
| DLP.Incident.policy.policy_type | String | The policy type, for example network. |
| DLP.Incident.policy.policy_version | String | The policy version. |
| DLP.Incident.device_info | Unknown | The device details, for example its IP address and serial number. Returned as an object or a list. |
| DLP.Incident.peripheral_info | Unknown | The peripheral device details. |
| DLP.Incident.endpoint_os_info | Unknown | The endpoint operating system details. |
| DLP.Incident.exception_rule_results.id | String | The exception rule ID. |
| DLP.Incident.exception_rule_results.action | String | The exception rule action. |
| DLP.Incident.exception_rule_results.data_profile_id | String | The data profile ID of the exception rule. |
| DLP.Incident.exception_rule_results.destination_app | String | The destination application of the exception rule. |
| DLP.Incident.exception_rule_results.destination_url | String | The destination URL of the exception rule. |
| DLP.Incident.exception_rule_results.source_user | String | The source user of the exception rule. |
| DLP.Incident.exception_rule_results.source_group | String | The source group of the exception rule. |
| DLP.Incident.exception_rule_results.log_severity | String | The log severity of the exception rule. |
| DLP.Incident.exception_rule_results.version | Unknown | The exception rule version. |

#### Command example

```!pan-dlp-get-incident-details incident_id=1b4e28ba-2fa1-11d2-883f-0016d3cca427```

#### Context Example

```json
{
    "DLP": {
        "Incident": {
            "id": "1b4e28ba-2fa1-11d2-883f-0016d3cca427",
            "tsg_id": "1000000000",
            "control_point": "NGFW",
            "created_date": 1700000000000000,
            "modified_date": 1700000000000000,
            "status": "New",
            "severity": "1",
            "direction": "upload",
            "report_id": "1234567890",
            "report_date": 1700000000000000,
            "source_region": "US",
            "source": "10.0.0.1",
            "destination": "10.0.0.2",
            "url": "https://example.com/upload",
            "action": "alert",
            "asset_id": "1b4e28ba-2fa1-11d2-883f-0016d3cca427",
            "asset_name": "document.pdf",
            "asset_hash": "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "asset_size": 118716.0,
            "app_id": "109",
            "app_type": "web-browsing",
            "app_tags": [],
            "data_profiles": [
                {
                    "id": "1001",
                    "name": "Encrypted File",
                    "version": 5
                },
                {
                    "id": "1002",
                    "is_parent": true,
                    "name": "RFC1918 Profile",
                    "version": 4
                }
            ],
            "data_patterns": [
                {
                    "id": "0123456789abcdef01234567",
                    "name": "Encrypted File Pattern",
                    "high_confidence_frequency": 1
                }
            ],
            "peripheral_info": {},
            "policy": {
                "policy_type": "network"
            },
            "device_info": {
                "ip": "10.0.0.1",
                "loggedin_users": [],
                "serial_number": "000000000000"
            },
            "endpoint_os_info": {},
            "user_id": "user@example.com",
            "exception_rule_results": [],
            "user_email": "user@example.com",
            "user_name": "Test User",
            "user_location": "HQ",
            "user_department": "Finance",
            "user_manager": "CN=Test Manager,DC=example,DC=com"
        }
    }
}
```

#### Human Readable Output

>### DLP Incident 1b4e28ba-2fa1-11d2-883f-0016d3cca427
>
>|ID|Status|Severity|Action|Channel|User Email|User Name|User Department|User Manager|URL|Source|Destination|Asset Name|Data Profiles|
>|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
>| 1b4e28ba-2fa1-11d2-883f-0016d3cca427 | New | 1 | alert | NGFW | user@example.com | Test User | Finance | CN=Test Manager,DC=example,DC=com | https://example.com/upload | 10.0.0.1 | 10.0.0.2 | document.pdf | Encrypted File, RFC1918 Profile |

### pan-dlp-exemption-eligible

***
Determines whether exemption can be granted on incidents from a certain data profile.

#### Base Command

`pan-dlp-exemption-eligible`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| data_profile | The name of the data profile. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DLP.exemption.eligible | boolean | Whether the data profile is eligible for exemption. |

### pan-dlp-slack-message

***
Gets the Slack bot message to send to the user for gathering feedback.

#### Base Command

`pan-dlp-slack-message`

#### Input

| **Argument Name** | **Description**                                          | **Required** |
| --- |----------------------------------------------------------| --- |
| user | The name of the user that receives this message.         | Required |
| file_name | The name of the file that triggered the incident.        | Required |
| data_profile_name | The data profile name associated with the incident.      | Required |
| snippets | The snippets of the violation.                           | Optional |
| app_name | The name of the application that performed the activity. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| DLP.slack_message | string | The Slack bot message. |

### pan-dlp-reset-last-run

***
Deprecated.  Reset the "last run" timestamp via the integration instance configuration window.

#### Base Command

`pan-dlp-reset-last-run`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

## Troubleshooting

In case specific DLP incidents are not appearing on the Cortex tenant, verify the following:

1. **Incident Filter Configuration**
   - Every configured *DLP* filter parameter narrows the fetch, and the filters are combined with AND. An incident is fetched only if it matches all of them.
   - Leave a filter empty to stop it narrowing the fetch. Clearing every filter fetches all incidents the tenant can see.
   - Check the Strata Cloud Manager incident details to confirm the values the incidents actually carry, and make sure each configured filter includes them.
   - The free-text filters are matched exactly and are case-sensitive. *DLP Data Profile IDs* and *DLP Data Pattern IDs* take numeric IDs - a profile or pattern name matches nothing.

2. **DLP Regions Configuration**
   - Check the Strata Cloud Manager to confirm which regions generated the incidents.
   - **Note**: The *DLP Regions* dropdown menu shows all currently-supported regions.
   - Ensure all regions where incidents originated are selected from the dropdown menu.
