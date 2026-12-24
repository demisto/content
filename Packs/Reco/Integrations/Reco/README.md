Reco is the leader in SaaS & AI Security — securing AI sprawl across SaaS apps and agents. This integration connects Reco's SaaS & AI Security platform to Cortex XSOAR, enabling real-time threat response, posture management, AI governance, and identity risk workflows.

This integration was integrated and tested with Reco External API v1.

## Configure Reco in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL (e.g. https://host.reco.ai/api/v1) | Base URL of your Reco instance | True |
| JWT app token | API Token (Bearer) | True |
| Trust any certificate (not secure) | Skip TLS verification | False |
| Use system proxy settings | Route requests through the system proxy | False |
| Incident type | Incident type to map Reco alerts to | False |
| Fetch incidents | Enable automatic incident fetching | False |
| Max fetch | Maximum incidents to fetch per run (up to 500) | False |
| Source | Filter fetched incidents by SaaS source | False |
| Before | The Created At time before which the integration fetches incidents. A date-only value \(for example, 2026-10-31\) includes that entire day. | False |
| After | Fetch incidents created after this timestamp | False |
| Minimum risk level (e.g. MEDIUM fetches medium and higher) | The minimum severity threshold for fetched incidents. Accepts a single value: LOW, MEDIUM, HIGH, or CRITICAL (or numeric equivalents 10, 20, 30, 40). Alerts at or above this severity are fetched. | False |
| SaaS application/platform | A comma-separated list of SaaS applications or platforms from which to fetch alerts \(for example, Microsoft 365, Okta\). The Reco API matches each value against the app instance name and applies this filter before the integration ingests the alerts. | False |
| Alert status | The statuses of the alerts to fetch. Leave empty to fetch alerts in any status. The integration never fetches alerts in the Preview state. | False |
| Include labels | A comma-separated list of labels \(for example, Identity, Privileged Access\). The integration fetches only alerts that have at least one of these labels. Labels are assigned to the alert policy in Reco. | False |
| Exclude labels | A comma-separated list of labels. The integration does not fetch alerts that have any of these labels, but still fetches alerts that have no labels. | False |
| Advanced filter (SCIM) | The advanced Reco SCIM v2 filter expression. The integration combines it with all of the filters above using AND. Use it for OR and NOT logic and for any other alert field the Reco API can filter on, for example, actors co "@example.com" or description co "Former Employees". Some older Reco versions reject the SCIM "in" operator on severity and status. If you get an error, use "eq" clauses joined with "or". | False |
| First fetch timestamp | How far back to fetch on first run (e.g. `7 days`, `12 hours`) | False |

### Filtering alerts before ingestion

The *SaaS application/platform*, *Alert status*, *Include labels*, *Exclude labels*, *Source*, *Minimum risk level*, and *Advanced filter (SCIM)* parameters are all evaluated by the Reco API, so alerts you do not want are never returned to Cortex (as opposed to a classifier or mapper, which runs after retrieval). Filters are combined with AND; values inside one list parameter are combined with OR, except *Exclude labels*, where an alert carrying any listed label is excluded.

Use *Advanced filter (SCIM)* for anything else, for example `actors co "@example.com" or description co "Former Employees"`. The Test button sends exactly the query that fetch-incidents sends, so an invalid filter fails at configuration time.

**Limitations:** the Reco alerts API does not currently expose a policy ID, policy type, or issue type field on alerts, so alerts cannot be filtered on those at the source. To approximate, use *Include labels* (labels are assigned to policies in Reco) or an *Advanced filter* on `description`, which holds the policy name for policy-based alerts. Some older Reco versions reject the SCIM `in` operator on severity and status; if you get an error, use `eq` clauses joined with `or`.

### Retrieving alerts on demand

***reco-list-alerts***, ***reco-fetch-alerts***, and ***reco-get-alert*** retrieve alerts for investigations, mapping tests, and backfills. They never read or change the fetch-incidents last-run timestamp or configuration, so they are safe to run against a production instance.

## SCIM v2 Filters

All `reco-list-*` commands accept an optional `filters` argument using SCIM v2 syntax:

| Operator | Meaning | Example |
| --- | --- | --- |
| `eq` | Equals | `severity eq "HIGH"` |
| `ne` | Not equals | `status ne "CLOSED"` |
| `co` | Contains | `email co "@example.com"` |
| `sw` | Starts with | `name sw "John"` |
| `gt` / `ge` | Greater than / or equal | `createdAt gt "2024-01-01T00:00:00Z"` |
| `lt` / `le` | Less than / or equal | `lastSeen le "2024-12-31T23:59:59Z"` |
| `in` | Matches any listed value | `severity in ["HIGH","CRITICAL"]` |
| `not in` | Excludes listed values | `status not in ["CLOSED"]` |
| `and` / `or` / `not` | Logical operators | `isAdmin eq true and hasMfa eq false` |

Pagination is embedded in the filter string: `limit eq 100 and page eq 1`.

## Commands

### reco-add-comment-to-alert

***
Add a comment to an alert in Reco.

#### Base Command

`reco-add-comment-to-alert`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | Alert ID to add the comment to. | Required |
| comment | Comment text. | Required |

### reco-update-incident-timeline

***
Add a comment to an incident timeline in Reco.

#### Base Command

`reco-update-incident-timeline`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| incident_id | Incident ID. | Required |
| comment | Comment text. | Required |

### reco-resolve-visibility-event

***
Resolve an event in a Reco Finding.

#### Base Command

`reco-resolve-visibility-event`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_id | Entity ID of the file to resolve. | Required |
| label_name | Label name to resolve (e.g. `Accessible to All Org Users`). | Required |

### reco-get-risky-users

***
List all accounts flagged as risky (auto-paginates all results).

#### Base Command

`reco-get-risky-users`

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.RiskyUsers.id | String | Account ID |
| Reco.RiskyUsers.name | String | Account display name |
| Reco.RiskyUsers.accountEmail | String | Account email address |
| Reco.RiskyUsers.permissions | String | Account permissions (ADMIN / PRIVILEGED / STANDARD) |
| Reco.RiskyUsers.hasMfa | String | MFA status (MFA / NOMFA / NA) |
| Reco.RiskyUsers.openAlerts | Number | Number of open alerts for this account |
| Reco.RiskyUsers.isAdmin | Boolean | Whether the account has admin privileges |
| Reco.RiskyUsers.isRiskyUser | Boolean | Whether the account is flagged as risky |
| Reco.RiskyUsers.lastSeen | Date | Last activity timestamp |
| Reco.RiskyUsers | Unknown | Risky Users. |

### reco-add-risky-user-label

***
Tag a user as risky in Reco.

#### Base Command

`reco-add-risky-user-label`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| email_address | Email address of the user to tag as risky. | Required |

### reco-add-leaving-org-user-label

***
Tag a user as a departing employee in Reco.

#### Base Command

`reco-add-leaving-org-user-label`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| email_address | Email address of the user to tag as departing. | Required |

### reco-get-assets-user-has-access-to

***
List files a user has access to.

#### Base Command

`reco-get-assets-user-has-access-to`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| email_address | User email address. | Required |
| only_sensitive | Return only sensitive assets. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Assets | Unknown | Assets the user has access to |

### reco-get-sensitive-assets-by-name

***
Find sensitive assets by name.

#### Base Command

`reco-get-sensitive-assets-by-name`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| asset_name | Asset name to search for. | Required |
| regex_search | Use substring/contains matching instead of exact match. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.SensitiveAssets.id | String | Asset ID |
| Reco.SensitiveAssets.name | String | Asset name |
| Reco.SensitiveAssets.owner | String | Asset owner |
| Reco.SensitiveAssets.url | String | Asset URL |
| Reco.SensitiveAssets.sensitivityLevel | Number | Sensitivity level (30=HIGH, 40=CRITICAL) |
| Reco.SensitiveAssets.permissionVisibility | String | Permission visibility (PUBLIC / INTERNAL / RESTRICTED) |
| Reco.SensitiveAssets.location | String | File path |
| Reco.SensitiveAssets.dataCategories | Unknown | Detected data categories |
| Reco.SensitiveAssets.file_name | String | The name of the asset. |
| Reco.SensitiveAssets.file_owner | String | The owner of the asset. |
| Reco.SensitiveAssets.file_url | Unknown | Json string of the asset's url and the name. |
| Reco.SensitiveAssets.currently_permitted_users | String | List of currently permitted users. |
| Reco.SensitiveAssets.visibility | String | Visibility of the asset. |
| Reco.SensitiveAssets.source | String | SaaS tool source of the asset. |
| Reco.SensitiveAssets.sensitivity_level | Number | The sensitivity level of the asset. |

### reco-get-sensitive-assets-by-id

***
Find sensitive assets by ID.

#### Base Command

`reco-get-sensitive-assets-by-id`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| asset_id | Asset ID. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.SensitiveAssets.id | String | Asset ID |
| Reco.SensitiveAssets.name | String | Asset name |
| Reco.SensitiveAssets.owner | String | Asset owner |
| Reco.SensitiveAssets.url | String | Asset URL |
| Reco.SensitiveAssets.sensitivityLevel | Number | Sensitivity level (30=HIGH, 40=CRITICAL) |
| Reco.SensitiveAssets.permissionVisibility | String | Permission visibility (PUBLIC / INTERNAL / RESTRICTED) |
| Reco.SensitiveAssets.location | String | File path |
| Reco.SensitiveAssets.dataCategories | Unknown | Detected data categories |
| Reco.SensitiveAssets.file_name | String | The name of the asset. |
| Reco.SensitiveAssets.file_owner | String | The owner of the asset. |
| Reco.SensitiveAssets.file_url | Unknown | Json string of the asset's url and the name. |
| Reco.SensitiveAssets.currently_permitted_users | String | List of currently permitted users. |
| Reco.SensitiveAssets.visibility | String | Visibility of the asset. |
| Reco.SensitiveAssets.source | String | SaaS tool source of the asset. |
| Reco.SensitiveAssets.sensitivity_level | Number | The sensitivity level of the asset. |

### reco-get-assets-by-id

***
Find any asset by ID.

#### Base Command

`reco-get-assets-by-id`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| asset_id | Asset ID. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.SensitiveAssets.id | String | Asset ID |
| Reco.SensitiveAssets.name | String | Asset name |
| Reco.SensitiveAssets.owner | String | Asset owner |
| Reco.SensitiveAssets.url | String | Asset URL |
| Reco.SensitiveAssets.sensitivityLevel | Number | Sensitivity level (30=HIGH, 40=CRITICAL) |
| Reco.SensitiveAssets.permissionVisibility | String | Permission visibility (PUBLIC / INTERNAL / RESTRICTED) |
| Reco.SensitiveAssets.location | String | File path |
| Reco.SensitiveAssets.dataCategories | Unknown | Detected data categories |
| Reco.SensitiveAssets.file_name | String | The name of the asset. |
| Reco.SensitiveAssets.file_owner | String | The owner of the asset. |
| Reco.SensitiveAssets.file_url | Unknown | Json string of the asset's url and the name. |
| Reco.SensitiveAssets.currently_permitted_users | String | List of currently permitted users. |
| Reco.SensitiveAssets.visibility | String | Visibility of the asset. |
| Reco.SensitiveAssets.source | String | SaaS tool source of the asset. |
| Reco.SensitiveAssets.sensitivity_level | Number | The sensitivity level of the asset. |

### reco-get-link-to-user-overview-page

***
Generate a deep link to the Reco UI overview page for an entity.

#### Base Command

`reco-get-link-to-user-overview-page`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity | Entity type (e.g. `RM_LINK_TYPE_USER`). | Required |
| param | Entity ID or email. | Optional |

### reco-get-3rd-parties-accessible-to-data-list

***
List third-party domains that have access to sensitive data.

#### Base Command

`reco-get-3rd-parties-accessible-to-data-list`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| last_interaction_time_in_days | Include domains with activity within this many days. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Domains.domain | String | Third-party domain |
| Reco.Domains.last_activity | String | Last interaction date |
| Reco.Domains.files_num | Number | Number of files accessible |
| Reco.Domains.users_with_access_num | Number | Number of users with access |

### reco-get-sensitive-assets-with-public-link

***
List sensitive assets exposed via a public link.

#### Base Command

`reco-get-sensitive-assets-with-public-link`

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Assets.asset_id | String | Asset ID |
| Reco.Assets.asset | Unknown | Asset metadata |
| Reco.Assets.data_category | String | Primary data category |
| Reco.Assets.data_categories | String | Data categories of the asset |
| Reco.SensitiveAssets.location | String | Path of the asset |
| Reco.SensitiveAssets.source | String | SaaS tool source of the asset |
| Reco.Assets.last_access_date | String | Last access date |

### reco-get-files-shared-with-3rd-parties

***
List files shared with a specific third-party domain.

#### Base Command

`reco-get-files-shared-with-3rd-parties`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| domain | Third-party domain to query. | Required |
| last_interaction_time_in_days | Include files with activity within this many days. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Assets.asset_id | String | Asset ID |
| Reco.Assets.location | String | File location |
| Reco.Assets.file_owner | String | File owner |
| Reco.Assets.asset | Unknown | Asset metadata |
| Reco.Assets.data_category | String | Data category of the asset |
| Reco.Assets.users | String | Users the file is shared with |
| Reco.Assets.domain | String | Third-party domain |
| Reco.Assets.last_access_date | String | Last access date |

### reco-change-alert-status

***
Update the status of a Reco alert. The `ALERT_STATUS_NEW`, `ALERT_STATUS_IN_PROGRESS`, and `ALERT_STATUS_CLOSED` statuses on threat alerts use the Reco External API, falling back to the previous endpoint for posture issues and for tokens without the alert write permission.

#### Base Command

`reco-change-alert-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | Alert ID. | Required |
| status | New status. Possible values: `ALERT_STATUS_NEW`, `ALERT_STATUS_IN_PROGRESS`, `ALERT_STATUS_CLOSED`, `ALERT_STATUS_PREVIEW`, `ALERT_STATUS_TO_REVIEW`, `ALERT_STATUS_PASSED`, `ALERT_STATUS_RISK_ACCEPTED`, `ALERT_STATUS_RISK_MITIGATED`, `ALERT_STATUS_NA`, `ALERT_STATUS_NA_NEW`, `ALERT_STATUS_NA_NO_AD`, `ALERT_STATUS_NOT_APPLICABLE`. | Required |

### reco-get-user-context-by-email-address

***
Get identity context for a user by email address.

#### Base Command

`reco-get-user-context-by-email-address`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| email_address | User email address. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.User.id | String | Identity ID |
| Reco.User.email | String | Primary email address |
| Reco.User.name | String | Full name |
| Reco.User.departments | String | Departments |
| Reco.User.jobTitles | String | Job titles |
| Reco.User.isFormer | Boolean | Whether the user is a former employee |
| Reco.User.isInternal | Boolean | Whether the user is an internal employee |
| Reco.User.openAlerts | Number | Number of open alerts |
| Reco.User.lastSeen | Date | Last activity timestamp |
| Reco.User.email_account | String | The email of the user. |
| Reco.User.full_name | String | The user full name. |
| Reco.User.job_titles | String | Job Title. |
| Reco.User.category | String | Category. |
| Reco.User.groups | String | The groups user is member of. |
| Reco.User.labels | Unknown | User Labels. |

### reco-get-files-exposed-to-email-address

***
List files accessible to a specific email address.

#### Base Command

`reco-get-files-exposed-to-email-address`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| email_address | Email address. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Assets.asset_id | String | Asset ID |
| Reco.Assets.asset | Unknown | Asset metadata |
| Reco.Assets.data_category | String | Data category of the asset |
| Reco.Assets.data_categories | String | Data categories of the asset |
| Reco.Assets.location | String | File location |
| Reco.Assets.source | String | SaaS tool source of the asset |
| Reco.Assets.last_access_date | String | Last access date |
| Reco.Assets.email_account | String | Email account with access |
| Reco.Assets.file_owner | String | File owner |

### reco-get-assets-shared-externally

***
List files an owner has shared outside the organization.

#### Base Command

`reco-get-assets-shared-externally`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| email_address | File owner email address. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Assets.asset_id | String | Asset ID |
| Reco.Assets.asset | Unknown | Asset metadata |
| Reco.Assets.data_category | String | Data category of the asset |
| Reco.Assets.data_categories | String | Data categories of the asset |
| Reco.SensitiveAssets.location | String | Path of the asset |
| Reco.SensitiveAssets.source | String | SaaS tool source of the asset |
| Reco.Assets.last_access_date | String | Last access date |
| Reco.Assets.file_owner | String | File owner |

### reco-get-private-email-list-with-access

***
List private (non-corporate) email addresses with file access.

#### Base Command

`reco-get-private-email-list-with-access`

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.privateEmails.email_account | String | Private email account |
| Reco.privateEmails.primary_email | String | Associated corporate email |
| Reco.privateEmails.files_num | Number | Number of files accessible |
| Reco.privateEmails.user_category | String | User category |

### reco-get-alert-ai-summary

***
Get an AI-generated summary of an alert.

#### Base Command

`reco-get-alert-ai-summary`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | Alert ID. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.AlertSummary.markdown | String | Markdown-formatted alert summary |

### reco-get-apps

***
List all discovered SaaS applications (auto-paginates all results).

#### Base Command

`reco-get-apps`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| before | Filter apps last seen before this date. | Optional |
| after | Filter apps last seen after this date. | Optional |
| limit | Page size (omit for all results). | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Apps.id | String | The unique identifier of the application. |
| Reco.Apps.name | String | The name of the application. |
| Reco.Apps.category | String | The category of the application. |
| Reco.Apps.usersCount | Number | The number of users with access to the application. |
| Reco.Apps.authorization | String | The authorization/sanction status of the application. |
| Reco.Apps.authType | String | The authentication type used by the application. |
| Reco.Apps.isUsingAi | Boolean | Whether the application uses AI. |
| Reco.Apps.isShadowApp | Boolean | Whether the application is a shadow/unmanaged app. |
| Reco.Apps.vendorGrade | String | The vendor security grade of the application. |
| Reco.Apps.aiCapability | String | The AI capability description for the application. |
| Reco.Apps.lastSeen | Date | The last activity timestamp for the application. |
| Reco.Apps.app_name | String | The name of the application. |
| Reco.Apps.app_id | String | The unique identifier of the application. |
| Reco.Apps.risk_score | Number | The risk score of the application. |
| Reco.Apps.users_count | Number | The number of users with access to the application. |
| Reco.Apps.data_access | String | The data access level of the application. |
| Reco.Apps.updated_at | Date | The last update timestamp of the application. |
| Reco.Apps.created_at | Date | The creation timestamp of the application. |
| Reco.Apps.status | String | The status of the application. |

### reco-set-app-authorization-status

***
Set authorization status for an application in Reco.

#### Base Command

`reco-set-app-authorization-status`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| app_id | Application ID to update authorization status for. | Required |
| authorization_status | Authorization status to set for the application. Possible values are: AUTH_STATUS_UNSPECIFIED, AUTH_STATUS_TO_REVIEW, AUTH_STATUS_SANCTIONED, AUTH_STATUS_UNSANCTIONED, AUTH_STATUS_ACCEPTED_RISK, AUTH_STATUS_EVALUATING, AUTH_STATUS_UNDER_INVESTIGATION, AUTH_STATUS_INVESTIGATED, AUTH_STATUS_CLOUD_INVENTORY, AUTH_STATUS_SYSTEM_SANCTIONED. | Required |
| app_type | The app inventory that the application belongs to. The default is APP_ENTITY_TYPE_APP_DISCOVERY. Possible values are: APP_ENTITY_TYPE_APP_DISCOVERY, APP_ENTITY_TYPE_SAAS_TO_SAAS, APP_ENTITY_TYPE_APP_PORTFOLIO. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.AppAuthorization.app_id | String | The application ID that was updated. |
| Reco.AppAuthorization.authorization_status | String | The authorization status that was set. |
| Reco.AppAuthorization.updated | Boolean | The value that indicates whether the update was successful. |
| Reco.AppAuthorization.rows_affected | Number | Number of rows affected by the update operation. |

#### Command example

```
!reco-set-app-authorization-status app_id="microsoft.com" authorization_status="AUTH_STATUS_SANCTIONED"
```

### reco-add-exclusion-filter

***
Add values to a Reco classifier exclusion list.

#### Base Command

`reco-add-exclusion-filter`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| key_to_add | Exclusion key (e.g. `CASE_SENSITIVE_TERMS`, `OWNERS`, `FILE_IDS`, `LOCATIONS`). | Required |
| values_to_add | Comma-separated values to add. | Required |

---

## List Commands (External API)

All commands below accept `filters` (SCIM v2 expression) and `limit` (default 1000).

### reco-list-alerts

***
Lists Reco alerts for a specified time range and filters, without using or changing the fetch-incidents configuration or last-run timestamp. The Reco API applies all filters. The command returns alert summaries. To get full alert details, use reco-get-alert or reco-fetch-alerts.

#### Base Command

`reco-list-alerts`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| after | The date and time after which the returned alerts were created. Use the ISO 8601 format (for example, 2026-11-01T00:00:00Z) or a relative time (for example, 7 days ago). If you do not specify a time zone, the command uses UTC. | Optional |
| before | The date and time before which the returned alerts were created. Use the ISO 8601 format (for example, 2026-11-08T23:59:59Z) or a relative time. If you do not specify a time zone, the command uses UTC. A date-only value (for example, 2026-10-31) includes that entire day. | Optional |
| saas_platform | A comma-separated list of SaaS applications or platforms from which to return alerts (for example, Microsoft 365). The Reco API matches each value against the app instance name. | Optional |
| risk_level | A comma-separated list of the risk levels of the alerts to return. Possible values are LOW, MEDIUM, HIGH, or CRITICAL (or 10, 20, 30, 40). Unlike the integration parameter, this argument is an explicit list, not a minimum. | Optional |
| labels | A comma-separated list of labels (for example, Identity,Privileged Access). The command returns only alerts that have at least one of these labels. | Optional |
| exclude_labels | A comma-separated list of labels. The command excludes alerts that have any of these labels. | Optional |
| status | A comma-separated list of the statuses of the alerts to return. Possible values are: New, In Progress, Closed. | Optional |
| source | The value to search for in the alert source application (for example, GOOGLE_DRIVE). The command returns only alerts whose source application contains this value. | Optional |
| filters | The advanced Reco SCIM v2 filter expression. The command combines it with the other arguments using AND. Use it for OR and NOT logic and for other alert fields, for example, actors co "@example.com". | Optional |
| limit | The maximum number of alerts to return. Default is 50. | Optional |
| sort_order | The order of the results by creation time. Possible values are: descending, ascending. Default is descending. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Alerts.id | String | The alert ID. |
| Reco.Alerts.description | String | The alert description. |
| Reco.Alerts.severity | String | The alert severity \(LOW, MEDIUM, HIGH, CRITICAL\). |
| Reco.Alerts.status | String | The alert status \(ALERT_STATUS_NEW, ALERT_STATUS_IN_PROGRESS, ALERT_STATUS_CLOSED\). |
| Reco.Alerts.createdAt | Date | The alert creation time. |
| Reco.Alerts.updatedAt | Date | The alert last update time. |
| Reco.Alerts.apps | Unknown | The source applications that triggered the alert. |
| Reco.Alerts.actors | Unknown | The actor emails involved in the alert. |
| Reco.Alerts.customLabels | Unknown | The custom labels of the policy that triggered the alert. |
| Reco.Alerts.instance.id | String | The ID of the app instance the alert belongs to. |
| Reco.Alerts.instance.appName | String | The name of the app instance the alert belongs to. |
| Reco.Alerts.ticketId | String | The linked ticket ID, if any. |
| Reco.Alerts.ticketUrl | String | The linked ticket URL, if any. |

#### Command example

`!reco-list-alerts after="2026-11-01T00:00:00Z" before="2026-11-08T23:59:59Z" saas_platform="Salesforce" risk_level="HIGH,CRITICAL" labels="Identity,Privileged Access" limit=500`

#### Context Example

```json
{
    "Reco": {
        "Alerts": [
            {
                "id": "0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40",
                "description": "Reco - Former Employees with Active Access to Salesforce",
                "severity": "HIGH",
                "status": "ALERT_STATUS_NEW",
                "createdAt": "2026-11-05T09:14:22.512340Z",
                "updatedAt": "2026-11-05T09:14:22.512340Z",
                "apps": [
                    "SALESFORCE_SOQL_API_EVENT_API"
                ],
                "actors": [
                    "jane.doe@example.com"
                ],
                "customLabels": [
                    "Privileged Access"
                ],
                "instance": {
                    "id": "0191f2aa-1c4b-7d33-9a10-5e6f7a8b9c0d",
                    "appName": "Salesforce Production",
                    "instanceType": ""
                },
                "ticketId": "",
                "ticketUrl": "",
                "businessUnits": [],
                "businessLines": [],
                "businessLineIds": []
            }
        ]
    }
}
```

#### Human Readable Output
>
> ### Reco Alerts
>
>|id|description|severity|status|createdAt|apps|instanceName|customLabels|
>|---|---|---|---|---|---|---|---|
>| 0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40 | Reco - Former Employees with Active Access to Salesforce | HIGH | ALERT_STATUS_NEW | 2026-11-05T09:14:22.512340Z | SALESFORCE_SOQL_API_EVENT_API | Salesforce Production | Privileged Access |

### reco-fetch-alerts

***
Retrieves full alert details, including policy violations, for a historical time range and filters. This is the same data that fetch-incidents ingests. Use this command for investigations, mapping tests, and controlled backfills. The command returns the alerts to the context only. It does not create incidents and does not use or change the fetch-incidents last-run timestamp.

#### Base Command

`reco-fetch-alerts`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| after | The date and time after which the returned alerts were created. Use the ISO 8601 format (for example, 2026-11-01T00:00:00Z) or a relative time (for example, 7 days ago). If you do not specify a time zone, the command uses UTC. | Optional |
| before | The date and time before which the returned alerts were created. Use the ISO 8601 format (for example, 2026-11-08T23:59:59Z) or a relative time. If you do not specify a time zone, the command uses UTC. A date-only value (for example, 2026-10-31) includes that entire day. | Optional |
| saas_platform | A comma-separated list of SaaS applications or platforms from which to return alerts (for example, Microsoft 365). The Reco API matches each value against the app instance name. | Optional |
| risk_level | A comma-separated list of the risk levels of the alerts to return. Possible values are LOW, MEDIUM, HIGH, or CRITICAL (or 10, 20, 30, 40). Unlike the integration parameter, this argument is an explicit list, not a minimum. | Optional |
| labels | A comma-separated list of labels (for example, Identity,Privileged Access). The command returns only alerts that have at least one of these labels. | Optional |
| exclude_labels | A comma-separated list of labels. The command excludes alerts that have any of these labels. | Optional |
| status | A comma-separated list of the statuses of the alerts to return. Possible values are: New, In Progress, Closed. | Optional |
| source | The value to search for in the alert source application (for example, GOOGLE_DRIVE). The command returns only alerts whose source application contains this value. | Optional |
| filters | The advanced Reco SCIM v2 filter expression. The command combines it with the other arguments using AND. Use it for OR and NOT logic and for other alert fields, for example, actors co "@example.com". | Optional |
| limit | The maximum number of alerts to return. The command enriches every alert with its full details, using one API call per alert, so large values are slow and might reach the command timeout. Default is 50. | Optional |
| sort_order | The order of the results by creation time. Possible values are: ascending, descending. Default is ascending. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Alerts.id | String | The alert ID. |
| Reco.Alerts.description | String | The alert description. |
| Reco.Alerts.severity | String | The alert severity \(LOW, MEDIUM, HIGH, CRITICAL\). |
| Reco.Alerts.status | String | The alert status \(ALERT_STATUS_NEW, ALERT_STATUS_IN_PROGRESS, ALERT_STATUS_CLOSED\). |
| Reco.Alerts.createdAt | Date | The alert creation time. |
| Reco.Alerts.updatedAt | Date | The alert last update time. |
| Reco.Alerts.apps | Unknown | The source applications that triggered the alert. |
| Reco.Alerts.actors | Unknown | The actor emails involved in the alert. |
| Reco.Alerts.customLabels | Unknown | The custom labels of the policy that triggered the alert. |
| Reco.Alerts.instance.id | String | The ID of the app instance the alert belongs to. |
| Reco.Alerts.instance.appName | String | The name of the app instance the alert belongs to. |
| Reco.Alerts.ticketId | String | The linked ticket ID, if any. |
| Reco.Alerts.ticketUrl | String | The linked ticket URL, if any. |
| Reco.Alerts.policyViolations | Unknown | The policy violations of the alert \(detailed alert only\). |

#### Command example

`!reco-fetch-alerts after="2026-10-01" before="2026-10-31" labels="Privileged Access" limit=10`

#### Context Example

```json
{
    "Reco": {
        "Alerts": [
            {
                "id": "0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40",
                "policyId": "0190d8b4-2a5c-7e61-b3f7-4c1d9e0a8b52",
                "description": "Reco - Former Employees with Active Access to Salesforce",
                "status": "ALERT_STATUS_NEW",
                "riskLevel": "HIGH",
                "policyViolations": [
                    {
                        "id": "0192a4c1-6d30-7a8e-b1c4-9d2e3f405a61",
                        "policyId": "0190d8b4-2a5c-7e61-b3f7-4c1d9e0a8b52",
                        "jsonData": {
                            "policy_title": "Reco - Former Employees with Active Access to Salesforce"
                        }
                    }
                ],
                "createdAt": "2026-11-05T09:14:22.512340Z",
                "updatedAt": "2026-11-05T09:14:22.512340Z",
                "instanceId": "0191f2aa-1c4b-7d33-9a10-5e6f7a8b9c0d",
                "extractionSources": [
                    "SALESFORCE_SOQL_API_EVENT_API"
                ],
                "riskType": "RISK_TYPE_USER",
                "alertType": "ALERT_TYPE_UNSPECIFIED",
                "customLabels": [
                    "Privileged Access"
                ]
            }
        ]
    }
}
```

#### Human Readable Output
>
> ### Reco Alerts (detailed)
>
>|id|description|severity|status|createdAt|apps|instanceName|customLabels|
>|---|---|---|---|---|---|---|---|
>| 0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40 | Reco - Former Employees with Active Access to Salesforce | HIGH | ALERT_STATUS_NEW | 2026-11-05T09:14:22.512340Z | SALESFORCE_SOQL_API_EVENT_API | Salesforce Production | Privileged Access |

### reco-get-alert

***
Retrieves a single Reco alert by ID, including its policy violations. The command does not use or change the fetch-incidents last-run timestamp.

#### Base Command

`reco-get-alert`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | The ID of the alert to retrieve. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Alerts.id | String | The alert ID. |
| Reco.Alerts.description | String | The alert description. |
| Reco.Alerts.severity | String | The alert severity \(LOW, MEDIUM, HIGH, CRITICAL\). |
| Reco.Alerts.status | String | The alert status \(ALERT_STATUS_NEW, ALERT_STATUS_IN_PROGRESS, ALERT_STATUS_CLOSED\). |
| Reco.Alerts.createdAt | Date | The alert creation time. |
| Reco.Alerts.updatedAt | Date | The alert last update time. |
| Reco.Alerts.apps | Unknown | The source applications that triggered the alert. |
| Reco.Alerts.actors | Unknown | The actor emails involved in the alert. |
| Reco.Alerts.customLabels | Unknown | The custom labels of the policy that triggered the alert. |
| Reco.Alerts.instance.id | String | The ID of the app instance the alert belongs to. |
| Reco.Alerts.instance.appName | String | The name of the app instance the alert belongs to. |
| Reco.Alerts.ticketId | String | The linked ticket ID, if any. |
| Reco.Alerts.ticketUrl | String | The linked ticket URL, if any. |
| Reco.Alerts.policyViolations | Unknown | The policy violations of the alert \(detailed alert only\). |

#### Command example

`!reco-get-alert alert_id="0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40"`

#### Context Example

```json
{
    "Reco": {
        "Alerts": {
            "id": "0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40",
            "policyId": "0190d8b4-2a5c-7e61-b3f7-4c1d9e0a8b52",
            "description": "Reco - Former Employees with Active Access to Salesforce",
            "status": "ALERT_STATUS_NEW",
            "riskLevel": "HIGH",
            "policyViolations": [
                {
                    "id": "0192a4c1-6d30-7a8e-b1c4-9d2e3f405a61",
                    "policyId": "0190d8b4-2a5c-7e61-b3f7-4c1d9e0a8b52",
                    "jsonData": {
                        "policy_title": "Reco - Former Employees with Active Access to Salesforce"
                    }
                }
            ],
            "createdAt": "2026-11-05T09:14:22.512340Z",
            "updatedAt": "2026-11-05T09:14:22.512340Z",
            "instanceId": "0191f2aa-1c4b-7d33-9a10-5e6f7a8b9c0d",
            "extractionSources": [
                "SALESFORCE_SOQL_API_EVENT_API"
            ],
            "riskType": "RISK_TYPE_USER",
            "alertType": "ALERT_TYPE_UNSPECIFIED",
            "customLabels": [
                "Privileged Access"
            ]
        }
    }
}
```

#### Human Readable Output
>
> ### Reco Alert 0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40
>
>|id|description|severity|status|createdAt|apps|instanceName|customLabels|
>|---|---|---|---|---|---|---|---|
>| 0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40 | Reco - Former Employees with Active Access to Salesforce | HIGH | ALERT_STATUS_NEW | 2026-11-05T09:14:22.512340Z | SALESFORCE_SOQL_API_EVENT_API | Salesforce Production | Privileged Access |

### reco-update-alert-severity

***
Sets the severity of a Reco threat alert. Reco records the change in its audit log.

#### Base Command

`reco-update-alert-severity`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| alert_id | The ID (UUID) of the alert, as returned in the id field by reco-list-alerts. | Required |
| severity | The new severity. Possible values are: LOW, MEDIUM, HIGH, CRITICAL. | Required |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Alerts.id | String | The alert ID. |
| Reco.Alerts.description | String | The alert description. |
| Reco.Alerts.riskLevel | String | The alert severity after the update. |
| Reco.Alerts.status | String | The alert status. |
| Reco.Alerts.updatedAt | Date | The alert last update time. |

#### Command example

`!reco-update-alert-severity alert_id="0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40" severity="CRITICAL"`

#### Context Example

```json
{
    "Reco": {
        "Alerts": {
            "id": "0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40",
            "description": "Reco - Former Employees with Active Access to Salesforce",
            "riskLevel": "CRITICAL",
            "status": "ALERT_STATUS_NEW",
            "updatedAt": "2026-11-05T09:14:22.512340Z"
        }
    }
}
```

#### Human Readable Output
>
>Alert 0192a4c1-6d3e-7f10-8a52-3b9e1c7d2f40 severity updated to CRITICAL

### reco-add-entity-label

***
Adds an existing label from the label catalog to a Reco entity.

#### Base Command

`reco-add-entity-label`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_id | The ID (UUID) of the entity to which to add the label. | Required |
| entity_type | The type of the entity. Possible values are: account, app, identity, posture, saas-to-saas, ip-address, ai-agent, device. | Required |
| label_name | The name of the label. When adding, the label must already exist in the label catalog of your Reco tenant. | Required |
| instance_id | The instance ID (UUID) for instance-scoped entities such as accounts. Leave empty for global entities. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

`!reco-add-entity-label entity_id="0b1f6c1e-6d7a-4f3b-9c52-1d2e3f4a5b6c" entity_type="identity" label_name="Privileged Access"`

#### Human Readable Output
>
>Label 'Privileged Access' added to identity 0b1f6c1e-6d7a-4f3b-9c52-1d2e3f4a5b6c

### reco-remove-entity-label

***
Removes a label from a Reco entity.

#### Base Command

`reco-remove-entity-label`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entity_id | The ID (UUID) of the entity from which to remove the label. | Required |
| entity_type | The type of the entity. Possible values are: account, app, identity, posture, saas-to-saas, ip-address, ai-agent, device. | Required |
| label_name | The name of the label. When adding, the label must already exist in the label catalog of your Reco tenant. | Required |
| instance_id | The instance ID (UUID) for instance-scoped entities such as accounts. Leave empty for global entities. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

`!reco-remove-entity-label entity_id="0b1f6c1e-6d7a-4f3b-9c52-1d2e3f4a5b6c" entity_type="identity" label_name="Privileged Access"`

#### Human Readable Output
>
>Label 'Privileged Access' removed from identity 0b1f6c1e-6d7a-4f3b-9c52-1d2e3f4a5b6c

### reco-list-events

***
List SaaS activity events.

#### Base Command

`reco-list-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "actor.email eq "user@example.com" and eventTime gt "2024-01-01T00:00:00Z""). | Optional |
| limit | The maximum number of events to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Events.id | String | Event ID |
| Reco.Events.eventType | String | Event type code |
| Reco.Events.formattedEventType | String | Human-readable event type |
| Reco.Events.application | String | Source SaaS application |
| Reco.Events.actorEmail | String | Actor email address |
| Reco.Events.actorName | String | Actor display name |
| Reco.Events.eventTime | Date | Event timestamp |
| Reco.Events.outcomeString | String | Event outcome description |

### reco-list-posture-issues

***
List security posture issues.

#### Base Command

`reco-list-posture-issues`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "severity eq "HIGH""). | Optional |
| limit | The maximum number of posture issues to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.PostureIssues.id | String | Issue ID |
| Reco.PostureIssues.name | String | Issue name |
| Reco.PostureIssues.severity | String | Severity (LOW/MEDIUM/HIGH/CRITICAL) |
| Reco.PostureIssues.checkStatus | String | Check status |
| Reco.PostureIssues.scorePercentage | Number | Compliance score percentage |
| Reco.PostureIssues.checkedInstance | Unknown | The SaaS instance this issue was checked against |
| Reco.PostureIssues.url | String | Link to issue in Reco UI |

### reco-list-accounts

***
List SaaS accounts.

#### Base Command

`reco-list-accounts`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "isRiskyUser eq true" or "accountEmail co "@example.com""). | Optional |
| limit | The maximum number of accounts to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Accounts.id | String | Account ID |
| Reco.Accounts.name | String | Account display name |
| Reco.Accounts.accountEmail | String | Account email address |
| Reco.Accounts.permissions | String | Permission level |
| Reco.Accounts.hasMfa | String | MFA status |
| Reco.Accounts.openAlerts | Number | Open alerts count |
| Reco.Accounts.isAdmin | Boolean | Admin flag |
| Reco.Accounts.isRiskyUser | Boolean | Risky user flag |
| Reco.Accounts.lastSeen | Date | Last activity |

### reco-list-devices

***
List managed and unmanaged devices.

#### Base Command

`reco-list-devices`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "isUnmanaged eq true" or "devicePlatform eq "Windows""). | Optional |
| limit | The maximum number of devices to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Devices.id | String | Device ID |
| Reco.Devices.name | String | Device name |
| Reco.Devices.devicePlatform | String | Device platform (Windows, macOS, iOS, Android, etc.) |
| Reco.Devices.os | String | Operating system of the device |
| Reco.Devices.osVersion | String | Operating system version |
| Reco.Devices.isUnmanaged | Boolean | Whether the device is unmanaged (not enrolled in MDM) |
| Reco.Devices.hasNonCompliant | Boolean | Whether the device has non-compliant policies |
| Reco.Devices.lastSeen | Date | Last activity timestamp |

### reco-list-ai-agents

***
List detected AI agents.

#### Base Command

`reco-list-ai-agents`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "authorization eq "AUTH_STATUS_UNSANCTIONED""). | Optional |
| limit | The maximum number of AI agents to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.AiAgents.id | String | AI agent ID |
| Reco.AiAgents.name | String | AI agent name |
| Reco.AiAgents.vendor | String | Vendor of the AI agent |
| Reco.AiAgents.type | String | Type of AI agent |
| Reco.AiAgents.authorization | String | Authorization/sanction status of the AI agent |
| Reco.AiAgents.agentStatus | String | Current status of the AI agent |
| Reco.AiAgents.risk | Number | Risk level of the AI agent (0=NA, 1=LOW, 2=MEDIUM, 3=HIGH, 4=CRITICAL) |
| Reco.AiAgents.lastUsage | Date | Last usage timestamp |

### reco-list-groups

***
List SaaS groups.

#### Base Command

`reco-list-groups`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "name co "Engineering""). | Optional |
| limit | The maximum number of groups to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Groups.id | String | Group ID |
| Reco.Groups.name | String | Group name |
| Reco.Groups.email | String | Group email address |
| Reco.Groups.membersCount | Number | Number of members in the group |
| Reco.Groups.appsCount | Number | Number of apps the group has access to |

### reco-list-saas-to-saas

***
List SaaS-to-SaaS OAuth grants.

#### Base Command

`reco-list-saas-to-saas`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "authorization eq "AUTH_STATUS_UNSANCTIONED" or permissionRisk eq "30""). | Optional |
| limit | The maximum number of SaaS-to-SaaS grants to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.SaasToSaas.id | String | SaaS-to-SaaS grant ID |
| Reco.SaasToSaas.plugin | String | The plugin or app name receiving the grant |
| Reco.SaasToSaas.authorization | String | Authorization status of the grant |
| Reco.SaasToSaas.permissionRisk | String | Permission risk level (10=LOW, 20=MEDIUM, 30=HIGH) |
| Reco.SaasToSaas.accounts | Number | Number of accounts with this grant |
| Reco.SaasToSaas.aiCapability | String | AI capability of the third-party app |
| Reco.SaasToSaas.lastSeen | Date | Last activity timestamp for this grant |

### reco-list-ip-addresses

***
List observed IP addresses.

#### Base Command

`reco-list-ip-addresses`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "country eq "CN" or hasVpn eq true"). | Optional |
| limit | The maximum number of IP addresses to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.IpAddresses.ipAddress | String | The IP address or CIDR range |
| Reco.IpAddresses.country | String | Country of the IP address |
| Reco.IpAddresses.asnName | String | ASN name of the IP address |
| Reco.IpAddresses.eventsCount | Number | Number of events from this IP |
| Reco.IpAddresses.usersCount | Number | Number of users seen from this IP |
| Reco.IpAddresses.hasVpn | Boolean | Whether the IP is associated with a VPN |
| Reco.IpAddresses.hasProxy | Boolean | Whether the IP is associated with a proxy |
| Reco.IpAddresses.lastEventTime | Date | Last event timestamp from this IP |

### reco-list-business-units

***
List external business units.

#### Base Command

`reco-list-business-units`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "name eq "Finance""). | Optional |
| limit | The maximum number of business units to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.BusinessUnits.id | String | Business unit ID |
| Reco.BusinessUnits.name | String | Business unit name |
| Reco.BusinessUnits.manager | String | Manager of the business unit |
| Reco.BusinessUnits.createdAt | Date | Creation timestamp of the business unit |

### reco-list-audit-logs

***
List Reco platform audit logs.

#### Base Command

`reco-list-audit-logs`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "userEmail eq "admin@example.com" and action eq "DELETE""). | Optional |
| limit | The maximum number of audit log entries to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.AuditLogs.id | String | Audit log entry ID |
| Reco.AuditLogs.userEmail | String | Email of the user who performed the action |
| Reco.AuditLogs.module | String | Module where the action was performed |
| Reco.AuditLogs.action | String | Action performed |
| Reco.AuditLogs.objectName | String | Name of the object affected |
| Reco.AuditLogs.timestamp | Date | Timestamp of the audit log entry |
| Reco.AuditLogs.remoteAddr | String | Remote IP address of the actor |

### reco-list-posture-checks

***
List posture check definitions.

#### Base Command

`reco-list-posture-checks`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "severity eq "HIGH" and apps co "Google""). | Optional |
| limit | The maximum number of posture check definitions to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.PostureChecks.id | String | Posture check ID |
| Reco.PostureChecks.name | String | Posture check name |
| Reco.PostureChecks.severity | String | Severity of the posture check |
| Reco.PostureChecks.policyType | String | Policy type of the posture check |
| Reco.PostureChecks.apps | Unknown | Applications this posture check applies to |
| Reco.PostureChecks.type | String | Type of posture check (built-in or custom) |

### reco-list-threat-detection-policies

***
List threat detection policies.

#### Base Command

`reco-list-threat-detection-policies`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "severity eq "HIGH" and status eq "ON""). | Optional |
| limit | The maximum number of policies to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.ThreatDetectionPolicies.id | String | Policy ID |
| Reco.ThreatDetectionPolicies.name | String | Policy name |
| Reco.ThreatDetectionPolicies.severity | String | Severity of the policy |
| Reco.ThreatDetectionPolicies.status | String | Status of the policy (ON, OFF, or PREVIEW) |
| Reco.ThreatDetectionPolicies.apps | Unknown | Applications monitored by the policy |
| Reco.ThreatDetectionPolicies.openAlerts | Number | Number of open alerts triggered by this policy |
| Reco.ThreatDetectionPolicies.type | String | Type of policy (built-in or custom) |

### reco-list-exclusions

***
List alert suppression exclusion rules.

#### Base Command

`reco-list-exclusions`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "policyName co "MFA""). | Optional |
| limit | The maximum number of exclusions to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.Exclusions.id | String | Exclusion rule ID |
| Reco.Exclusions.name | String | Exclusion rule name |
| Reco.Exclusions.policyName | String | Name of the policy this exclusion applies to |
| Reco.Exclusions.apps | Unknown | Applications this exclusion applies to |
| Reco.Exclusions.createdBy | String | User who created the exclusion |
| Reco.Exclusions.createdAt | Date | Creation timestamp of the exclusion |

### reco-list-app-instances

***
List integrated app instances (app portfolio). Only returns instances with an active integration status.

#### Base Command

`reco-list-app-instances`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| filters | The SCIM v2 filter expression (e.g. "isUsingAi eq true"). | Optional |
| limit | The maximum number of app instances to return. Default is 1000. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| Reco.AppInstances.id | String | App instance ID |
| Reco.AppInstances.name | String | App instance name |
| Reco.AppInstances.instanceType | String | Instance type |
| Reco.AppInstances.accountsCount | Number | Number of accounts |
| Reco.AppInstances.isUsingAi | Boolean | Whether AI features are used |
| Reco.AppInstances.saasToSaasCount | Number | SaaS-to-SaaS grant count |
| Reco.AppInstances.filesCount | Number | File count |

<~PLATFORM>

## License Requirements

The following configuration parameters require one of these licenses: **Cortex XSIAM** or **Agentix**:

- Fetch incidents

</~PLATFORM>
