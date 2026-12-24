# Overview

Doppel is a Modern Digital Risk Protection Solution, that detects the phishing and brand cyber attacks on the emerging channels. Doppel scans millions of channels online which includes, social media, domains, paid ads, dark web, emerging channels, etc. Doppel can identify the malicious content and cyber threats, and enables their customers to take down the digital risks proactively. The Cortex XSOAR pack for Doppel mirrors the alerts created by Doppel as Cortex XSOAR incidents. The pack also contains the commands to perform different operations on Doppel alerts.

## Authentication: API V1 vs V2

- **V1 (API Key)** — the default. Requests are authenticated with the static **API Key** header. Existing instances keep working unchanged after upgrading the pack.
- **V2 (OAuth 2.0 Client Credentials)** — recommended. The integration exchanges the **Client ID** and **Client Secret** for a short-lived access token (valid 24 hours), caches it, and refreshes it automatically before expiry. New Doppel API capabilities are added to V2 only.

**Note:** Doppel limits the number of successful token requests per Client ID per hour. The integration's built-in token caching stays well within this limit, but if the same Client ID is shared with other tools that request tokens aggressively, token requests may be throttled. Prefer a dedicated OAuth client for this integration (each Doppel organization can create up to 10).

## Configure Doppel on Cortex XSOAR

1. Navigate to **Settings & Info** > **Settings** > **Integrations** > **Instances**.
2. Search for Doppel.
3. Click **Add instance** to create and configure a new integration instance.

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Doppel Tenant URL | The Doppel server URL that will be used for calling the APIs. | True |
| API Version | The Doppel API version to use. V1 authenticates with a static API Key; V2 authenticates with OAuth 2.0 client credentials \(Client ID and Client Secret\). New Doppel API capabilities are added to V2 only, so V2 is recommended. | True |
| API Key \(V1\) | The API Key to use for connection with Doppel. Required when API Version is V1. | False |
| User API Key \(V1\) | The User API Key \(Optional\) to use for connection with Doppel. Applies to API Version V1 only. | False |
| Organization Code \(V1\) | Optional organization identifier used when your Doppel environment is organization-scoped. Applies to API Version V1 only; V2 scopes requests to your organization automatically. | False |
| Client ID \(V2\) / Client Secret \(V2\) | The OAuth 2.0 client credentials to use for connection with Doppel. Required when API Version is V2. An organization admin can create these from the **Version 2** tab on the **API Settings** page in Doppel Vision. | False |
| Trust Any Certificate (not secure) | When checked, SSL certificate verification is disabled. Use this only when the Doppel endpoint uses a self-signed or untrusted certificate. | False |
| Use System Proxy Settings | When checked, the integration uses the system proxy defined in the XSOAR engine configuration (d1.conf). This is required if the engine routes outbound traffic through a local or organizational proxy. | False |
| Fetch incidents |  | False |
| Incidents Fetch Interval | The interval specifies the cadence with which the Doppel alerts be fetched. | True |
| Incident type |  | False |
| Mirror Direction | Choose the direction to mirror the incident: None \(No mirroring\), Incoming \(from Doppel to Cortex XSOAR\), Outgoing \(from Cortex XSOAR to Doppel\), Incoming and Outgoing \(from/to Cortex XSOAR and Doppel\). Cortex XSOAR only parameter. | False |
| First fetch | First fetch timestamp \(&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days\). | False |
| Fetch incidents timeout | The time limit in seconds for fetch incidents to run. Leave this empty to cancel the timeout limit. | False |
| Number of incidents for each fetch. | Due to API limitations, the maximum is 100. | False |
| Select products to fetch | The products to fetch alerts for. If none is selected, alerts for all products are fetched. | False |
| Attach alert screenshots to incidents | Whether incoming mirroring downloads the alert screenshot and attaches it to the incident as a War Room file entry whenever the screenshot version changes. Screenshots are stored in your Cortex instance, so consider storage usage on high-volume tenants. The ***doppel-get-alert-screenshot*** command works regardless of this setting. | False |
| Trust any certificate (not secure) |  | False |
| Use system proxy settings |  | False |

4. Click **Test** to validate the URLs, token, and connection.

## Fetch alerts for selected products

By default, the integration fetches alerts for all Doppel products. To limit the fetch, select one or more products in the **Select products to fetch** parameter: *domains*, *social_media*, *mobile_apps*, *ecommerce*, *crypto*, *email*, *paid_ads*, *telco*, or *darkweb*. The parameter works the same way with API Version V1 and V2.

- When no product is selected, alerts for all products are fetched, including alerts for Doppel products that are not in the list.
- When one or more products are selected, only alerts for those products are fetched. Doppel applies the filter, so the *Number of incidents for each fetch* limit applies to the selected products only.
- The filter applies to alerts created after the last fetch. Changing the selection does not remove incidents that were already created, and does not fetch older alerts for a newly selected product.
- The filter applies to ***fetch-incidents*** only. Mirroring of existing incidents and the ***doppel-get-alerts*** command are not filtered.
- **Test** checks the selected products against Doppel, so a selection that Doppel rejects fails the test.

## Large alert backlogs

The Doppel API returns up to 50,000 results for one alert search. When a fetch matches more than that (for example, a first fetch with a long *First fetch* value on a large organization, or an instance that was disabled for a long time), Doppel refuses the search with HTTP 422 and the code *result_window_exceeded*.

- The integration then fetches the backlog in smaller time ranges, oldest alerts first, until it has caught up. No alert is skipped and no incident is created twice.
- The *Number of incidents for each fetch* limit applies to every run, so a large backlog takes several runs. To shorten it, reduce *First fetch* or select products in **Select products to fetch**.
- Fetch requests are unchanged when Doppel does not refuse the search.
- The ***doppel-get-alerts*** command does not narrow a search. It returns an error that contains *result_window_exceeded*. Narrow the search with *created_after* and *created_before*, or with *last_activity_timestamp* and *last_activity_before*.

## Dark web alerts

Dark web alerts (credential leaks and credit card leaks) are created with the **Doppel Alert Darkweb** incident type. The leak details of the alert are mapped to these incident fields:

| **Incident field** | **Leak type** | **Content** |
| --- | --- | --- |
| Doppel Leaked Email | Credential leak | The email address or username in the leaked credential. |
| Doppel Leaked Password | Credential leak | The password in the leaked credential, in clear text. |
| Doppel Credential URL | Credential leak | The URL the leaked credential was used for. |
| Doppel Leak Name | Credential leak, credit card leak | The name of the leak. |
| Doppel Card BIN | Credit card leak | The bank identification number (BIN) of the leaked card. |
| Doppel Card Last Four | Credit card leak | The last four digits of the leaked card. |

- Doppel returns the leak details only when the credentials of the instance are allowed to view dark web data. With API Version V1, this requires the **User API Key** of a user who has access to dark web data. With API Version V2, the API client needs the `leaked_credential.read` scope. When Doppel does not return the leak details, the incident is still created with the **Doppel Alert Darkweb** incident type and the leak fields stay empty.
- The leaked password is stored in clear text. Every user who can view the incident can read the **Doppel Leaked Password** field. Limit access to **Doppel Alert Darkweb** incidents accordingly.
- The leak details are also part of the alert data that the integration fetches, and of the alert's entity content that the incoming mapper stores in the Doppel entity content grid fields. The layout does not show these grid fields for **Doppel Alert Darkweb** incidents. The leak details are not copied to the incident labels.
- When incoming mirroring is enabled, the leak fields are updated together with the other mirrored fields.
- Dark web alerts that were fetched by an earlier version of the pack were created without a Doppel incident type. They are not reclassified.

## Commands

You can execute these commands from the Cortex XSOAR CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### doppel-get-alert

***

Retrieves the alert details by ID or entity. Must include either ID or entity.

#### Base Command

`doppel-get-alert`

#### Input

| **Argument Name** | **Description** | **Required** |  
| --- | --- | --- |  
| id | The ID of the alert to retrieve details for. | Optional |  
| entity | The alerted entity to retrieve details for. | Optional |  

#### Context Output

| **Path** | **Type** | **Description** |  
| --- | --- | --- |  
| Doppel.Alert.id | String | The unique identifier of the alert (e.g., TET-1953421). |  
| Doppel.Alert.entity | String | The URL or profile link related to the alert. |  
| Doppel.Alert.brand | String | The brand associated with the alert. |  
| Doppel.Alert.queue_state | String | The current state of the alert in the queue. |  
| Doppel.Alert.entity_state | String | The current state of the alert entity (e.g., active, inactive). |  
| Doppel.Alert.severity | String | The severity level of the alert (e.g., low, medium, high). |  
| Doppel.Alert.product | String | The product category associated with the alert (e.g., social media). |  
| Doppel.Alert.platform | String | The platform on which the alert was generated (e.g., Bluesky). |  
| Doppel.Alert.source | String | The source from which the alert was generated (e.g., Analyst Upload). |  
| Doppel.Alert.notes | Unknown | Additional notes related to the alert, if any. |  
| Doppel.Alert.created_at | Date | The timestamp when the alert was created. |  
| Doppel.Alert.doppel_link | String | The link to the alert on the Doppel platform. |  
| Doppel.Alert.entity_content | Unknown | Additional content related to the alert entity. |  
| Doppel.Alert.audit_logs.timestamp | Date | Timestamp when the audit log entry was created. |  
| Doppel.Alert.audit_logs.type | String | The type of audit log entry (e.g., alert_create). |  
| Doppel.Alert.audit_logs.value | String | The value of the audit log entry (e.g., needs_review). |  
| Doppel.Alert.audit_logs.changed_by | String | The user who made the change, if available. |  
| Doppel.Alert.audit_logs.metadata | Unknown | Additional metadata related to the audit log. |  
| Doppel.Alert.tags | Unknown | Tags associated with the alert. |  
| Doppel.Alert.uploaded_by | String | The user or source who uploaded the alert (e.g., Doppel). |  

#### Command example

```!doppel-get-alert id="TST-31"```

#### Context Example

```json
{
  "Doppel": {
    "Alert": {
      "id": "TST-31",
      "entity": "http://dummyrul.com",
      "brand": "test_brand",
      "queue_state": "doppel_review",
      "entity_state": "active",
      "severity": "medium",
      "product": "domains",
      "platform": "domains",
      "source": "Analyst Upload",
      "notes": null,
      "created_at": "2024-11-27T06:51:50.357664",
      "doppel_link": "https://app.doppel.com/alerts/TST-31222",
      "entity_content": {
        "root_domain": {
          "domain": "dummyrul.com",
          "registrar": null,
          "ip_address": null,
          "country_code": null,
          "hosting_provider": null,
          "contact_email": null
        }
      },
      "audit_logs": [
        {
          "timestamp": "2024-11-27T06:51:50.357664",
          "type": "alert_create",
          "value": "needs_review",
          "changed_by": "currentuser@doppel.com",
          "metadata": {}
        }
      ],
      "tags": [],
      "uploaded_by": "currentuser@doppel.com"
    }
  }
}
```

#### Human Readable Output

>### Alert Details
>
>| ID | Entity | Brand | Queue State | Entity State | Severity | Product | Platform | Source | Created At | Doppel Link | Uploaded By |  
>| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |  
>| TST-31 | <http://dummyrul.com> | test_brand | doppel_review | active | medium | domains | domains | Analyst Upload | 2024-11-27T06:51:50.357664 | [Doppel Link](https://app.doppel.com/alerts/TST-31222) | currentuser@doppel.com |  

### doppel-create-alert

***

Creates an alert for a specified entity. This command requires the entity to be provided in the arguments.

#### Base Command

`doppel-create-alert`

#### Input

| **Argument Name** | **Description** | **Required** |  
| --- | --- | --- |  
| entity | The entity for which the alert should be created. | Required |  

#### Context Output

| **Path** | **Type** | **Description** |  
| --- | --- | --- |  
| Doppel.CreatedAlert.id | String | The unique ID of the alert. |  
| Doppel.CreatedAlert.entity | String | The entity URL associated with the alert. |  
| Doppel.CreatedAlert.doppel_link | String | The link to view the alert in the Doppel platform. |  

#### Command example

```!doppel-create-alert entity="http://example.com"```

#### Context Example

```json
{
  "CreatedAlert": {
    "id": "TST-1001",
    "entity": "http://example.com",
    "doppel_link": "https://app.doppel.com/alerts/TST-1001"
  }
}
```

#### Human Readable Output

>### Created Alert
>
>| ID | Entity | Doppel Link |  
>| --- | --- | --- |  
>| TST-1001 | <http://example.com> | [Doppel Link](https://app.doppel.com/alerts/TST-1001) |  

### doppel-update-alert

***

Updates an alert in the Doppel platform. Either `alert_id` or `entity` must be specified.

#### Base Command

`doppel-update-alert`

#### Input

| **Argument Name** | **Description** | **Required** |  
| --- | --- | --- |  
| alert_id | The ID of the alert to update. Either `alert_id` or `entity` should be specified, not both. | Optional |  
| entity | The entity of the alert to update. Either `alert_id` or `entity` should be specified, not both. | Optional |  
| queue_state | Status of which queue the alert is in. Possible values are: `doppel_review`, `actioned`, `needs_confirmation`, `monitoring`, `taken_down`, `archived`. | Optional |  
| entity_state | State of the alert. Possible values are: `active`, `down`, `parked`. | Optional |  
| comment | A comment to add while updating the alert. | Optional |  

#### Context Output

| **Path** | **Type** | **Description** |  
| --- | --- | --- |  
| Doppel.UpdatedAlert.id | String | Unique identifier for the alert (e.g., TET-1953421). |  
| Doppel.UpdatedAlert.entity | String | The URL or identifier associated with the alert. |  
| Doppel.UpdatedAlert.brand | String | The brand associated with the alert. |  
| Doppel.UpdatedAlert.queue_state | String | The current state of the alert in the queue. |  
| Doppel.UpdatedAlert.entity_state | String | The current state of the alert entity. |  
| Doppel.UpdatedAlert.severity | String | The severity of the alert (e.g., Low, Medium, High). |  
| Doppel.UpdatedAlert.product | String | The product category related to the alert. |  
| Doppel.UpdatedAlert.platform | String | The platform associated with the alert (e.g., Bluesky). |  
| Doppel.UpdatedAlert.source | String | The source of the alert (e.g., Analyst Upload). |  
| Doppel.UpdatedAlert.notes | Unknown | Additional notes regarding the alert. |  
| Doppel.UpdatedAlert.created_at | Date | Timestamp when the alert was created. |  
| Doppel.UpdatedAlert.doppel_link | String | URL link to the alert in Doppel Vision. |  
| Doppel.UpdatedAlert.entity_content | Unknown | Content details of the alert entity. |  
| Doppel.UpdatedAlert.audit_logs.timestamp | Date | Timestamp of the audit log entry. |  
| Doppel.UpdatedAlert.audit_logs.type | String | The type of audit log entry. |  
| Doppel.UpdatedAlert.audit_logs.value | String | The value associated with the audit log entry. |  
| Doppel.UpdatedAlert.audit_logs.changed_by | String | The user who changed the alert, or null if system-generated. |  
| Doppel.UpdatedAlert.audit_logs.metadata | Unknown | Additional metadata related to the audit log entry. |  
| Doppel.UpdatedAlert.tags | Unknown | List of tags associated with the alert. |  
| Doppel.UpdatedAlert.uploaded_by | String | The user or system that uploaded the alert (e.g., Doppel). |  

#### Command example

```!doppel-update-alert alert_id="TST-31" queue_state="actioned" entity_state="down" comment="Updated due to new findings"```

#### Context Example

```json
{
  "Doppel": {
    "UpdatedAlert": {
      "id": "TST-31",
      "entity": "http://dummyrul.com",
      "brand": "test_brand",
      "queue_state": "actioned",
      "entity_state": "down",
      "severity": "medium",
      "product": "domains",
      "platform": "domains",
      "source": "Analyst Upload",
      "notes": null,
      "created_at": "2024-11-27T06:51:50.357664",
      "doppel_link": "https://app.doppel.com/alerts/TST-31222",
      "entity_content": {
        "root_domain": {
          "domain": "dummyrul.com",
          "registrar": null,
          "ip_address": null,
          "country_code": null,
          "hosting_provider": null,
          "contact_email": null
        }
      },
      "audit_logs": [
        {
          "timestamp": "2024-11-27T06:51:50.357664",
          "type": "alert_update",
          "value": "actioned",
          "changed_by": "currentuser@doppel.com",
          "metadata": {}
        }
      ],
      "tags": [],
      "uploaded_by": "currentuser@doppel.com"
    }
  }
}
```

#### Human Readable Output

>### Updated Alert Details
>
>| ID | Entity | Brand | Queue State | Entity State | Severity | Product | Platform | Source | Created At | Doppel Link | Uploaded By |  
>| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |  
>| TST-31 | <http://dummyrul.com> | test_brand | actioned | down | medium | domains | domains | Analyst Upload | 2024-11-27T06:51:50.357664 | [Doppel Link](https://app.doppel.com/alerts/TST-31222) | currentuser@doppel.com |  

### doppel-create-abuse-alert

***

Create an alert for the provided value to abuse box. Will fail if the alert value is invalid or is protected.

#### Base Command

`doppel-create-abuse-alert`

#### Input

| **Argument Name** | **Description** | **Required** |  
| --- | --- | --- |  
| entity | The entity for which the abuse alert should be created. | Required |  

#### Context Output

| **Path** | **Type** | **Description** |  
| --- | --- | --- |  
| Doppel.AbuseAlert.message | String | Message indicating the status of the submission process. |  

#### Command example

```!doppel-create-abuse-alert entity="http://malicious.com"```

#### Context Example

```json
{
  "Doppel": {
    "AbuseAlert": {
      "message": "Abuse alert created successfully"
    }
  }
}
```

#### Human Readable Output

>### Abuse Alert Submission
>
>| Message |  
>| --- |  
>| Abuse alert created successfully |  

### doppel-get-alert-screenshot

***

Fetch the alert's current screenshot from Doppel and attach it to the incident as a War Room file entry. The image is downloaded immediately after the URL is signed and stored durably in Cortex, so the signed URL's one-hour expiry does not matter. A file is attached only when the screenshot version changed since the last attachment; otherwise the command reports that the attached screenshot is already current.

#### Base Command

`doppel-get-alert-screenshot`

#### Input

| **Argument Name** | **Description** | **Required** |  
| --- | --- | --- |  
| id | The Doppel alert ID to fetch the screenshot for. | Required |  
| force | Whether to re-download and attach the screenshot even when the attached version is already current. Possible values are: true, false. Default is false. | Optional |  

#### Context Output

| **Path** | **Type** | **Description** |  
| --- | --- | --- |  
| Doppel.AlertScreenshot.id | String | The Doppel alert ID. |  
| Doppel.AlertScreenshot.version | String | The screenshot version identifier \(storage object name\) currently attached. |  
| Doppel.AlertScreenshot.attached | Boolean | Whether this run attached a new screenshot file. |  

#### Command example

```!doppel-get-alert-screenshot id="TET-1234"```

#### Human Readable Output

>Attached screenshot version 8f3a2c1.png for alert TET-1234.

### doppel-get-alerts

***

Retrieves a list of alerts. The result can be filtered by provided parameters.

#### Base Command

`doppel-get-alerts`

#### Input

| **Argument Name** | **Description** | **Required** |  
| --- | --- | --- |  
| search_key | Currently only supports search by URL. | Optional |  
| queue_state | New queue status to update alert with (ID required). Possible values: actioned, needs_confirmation, doppel_review, monitoring, taken_down, archived. | Optional |  
| product | Product category the report belongs to. Possible values: domains, social_media, mobile_apps, ecommerce, crypto, email, paid_ads, telco, darkweb. | Optional |  
| created_before | Filter alerts created before a specific time. Use the ISO 8601 format, such as 2020-01-01T00:11:22Z. For durations, enter values like '12 hours' or '7 days'. | Optional |  
| created_after | Filter alerts created after a specific time. Use the ISO 8601 format, such as 2020-01-01T00:11:22Z. For durations, enter values like '12 hours' or '7 days'. | Optional |  
| last_activity_timestamp | The filter for alerts whose last activity (creation or any update) occurred at or after a specific time. Use the ISO 8601 format, such as 2020-01-01T00:11:22Z. For durations, enter values like '12 hours' or '7 days'. | Optional |  
| last_activity_before | The filter for alerts whose last activity (creation or any update) occurred at or before a specific time. Use the ISO 8601 format, such as 2020-01-01T00:11:22Z. For durations, enter values like '12 hours' or '7 days'. | Optional |  
| sort_type | The field to sort the reports by. Defaults to date_sourced. Possible values: date_sourced, date_last_actioned. | Optional |  
| sort_order | The order to sort the reports by. Defaults to desc. Possible values: asc, desc. | Optional |  
| page | Page number for pagination; defaults to 0. | Optional |  
| page_size | The number of alerts to return per page. The maximum supported by the Doppel API is 200. | Optional |  
| tags | List of tags to filter alerts. | Optional |  

#### Context Output

| **Path** | **Type** | **Description** |  
| --- | --- | --- |  
| Doppel.GetAlerts.alerts.id | String | The unique ID of the alert. |  
| Doppel.GetAlerts.alerts.entity | String | The entity associated with the alert. |  
| Doppel.GetAlerts.alerts.brand | String | The brand related to the alert. |  
| Doppel.GetAlerts.alerts.queue_state | String | The queue state of the alert. |  
| Doppel.GetAlerts.alerts.entity_state | String | The current state of the entity (active/inactive). |  
| Doppel.GetAlerts.alerts.severity | String | The severity of the alert. |  
| Doppel.GetAlerts.alerts.product | String | The product related to the alert. |  
| Doppel.GetAlerts.alerts.platform | String | The platform associated with the alert. |  
| Doppel.GetAlerts.alerts.source | String | The source of the alert. |  
| Doppel.GetAlerts.alerts.created_at | Date | The timestamp when the alert was created. |  
| Doppel.GetAlerts.alerts.doppel_link | String | The link to the alert in the Doppel platform. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.domain | String | The domain associated with the alert. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.registrar | String | The registrar of the domain. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.ip_address | String | The IP address of the domain. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.country_code | String | The country code of the domain. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.hosting_provider | String | The hosting provider for the domain. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.contact_email | String | The contact email of the domain. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.mx_records | Unknown | The MX records associated with the domain. |  
| Doppel.GetAlerts.alerts.entity_content.root_domain.nameservers | Unknown | The nameservers associated with the domain. |  
| Doppel.GetAlerts.alerts.audit_logs.timestamp | Date | The timestamp of the audit log. |  
| Doppel.GetAlerts.alerts.audit_logs.type | String | The type of the audit log. |  
| Doppel.GetAlerts.alerts.audit_logs.value | String | The value associated with the audit log. |  
| Doppel.GetAlerts.alerts.audit_logs.changed_by | String | The user or system that changed the status. |  
| Doppel.GetAlerts.alerts.audit_logs.metadata | Unknown | Additional metadata for the audit log. |  
| Doppel.GetAlerts.alerts.tags | Unknown | The tags associated with the alert. |  
| Doppel.GetAlerts.alerts.uploaded_by | String | The source or user who uploaded the alert. |  
| Doppel.GetAlerts.metadata.count | Integer | The total count of alerts. |  
| Doppel.GetAlerts.metadata.page | Integer | The current page number in the results. |  
| Doppel.GetAlerts.metadata.total_pages | Integer | The total number of pages for the alerts. |  
| Doppel.GetAlerts.metadata.page_size | Integer | The number of alerts per page. |  

#### Command example

```!doppel-get-alerts search_key="http://example.com" sort_order="desc" page="1"```

#### Context Example

```json
{
  "Doppel": {
    "GetAlerts": {
      "alerts": [
        {
          "id": "ALERT-12345",
          "entity": "http://example.com",
          "brand": "Test Brand",
          "queue_state": "doppel_review",
          "entity_state": "active",
          "severity": "high",
          "product": "domains",
          "platform": "website",
          "source": "Analyst Upload",
          "created_at": "2024-11-27T10:20:30Z",
          "doppel_link": "https://app.doppel.com/alerts/ALERT-12345",
          "entity_content": {
            "root_domain": {
              "domain": "example.com",
              "registrar": "Example Registrar",
              "ip_address": "192.168.1.1",
              "country_code": "US",
              "hosting_provider": "Example Hosting",
              "contact_email": "contact@example.com"
            }
          },
          "audit_logs": [
            {
              "timestamp": "2024-11-27T10:21:00Z",
              "type": "alert_create",
              "value": "needs_review",
              "changed_by": "analyst@example.com",
              "metadata": {}
            }
          ],
          "tags": ["phishing", "malware"],
          "uploaded_by": "analyst@example.com"
        }
      ],
      "metadata": {
        "count": 1,
        "page": 1,
        "total_pages": 1,
        "page_size": 50
      }
    }
  }
}
```

#### Human Readable Output

>### Alert Details
>
>| ID | Entity | Brand | Queue State | Entity State | Severity | Product | Platform | Source | Created At | Doppel Link | Uploaded By |  
>| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |  
>| ALERT-12345 | <http://example.com> | Test Brand | doppel_review | active | high | domains | website | Analyst Upload | 2024-11-27T10:20:30Z | [Doppel Link](https://app.doppel.com/alerts/ALERT-12345) | analyst@example.com |  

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
Pushes local changes to the remote system. If an XSOAR Incident is closed, created via Doppel Integration, then on Doppel Portal the Alert status will be updated to `archived` status.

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

### Incident Mirroring

**Note:** The ***fetch-incidents*** command creates Cortex XSOAR incidents only for newly detected Doppel alerts. Changes made to a Doppel alert after it was fetched (such as queue state, entity state, or severity updates) are not pulled in by fetch. To keep existing incidents up to date with Doppel, enable mirroring and set the **Mirror Direction** parameter to Incoming or Incoming And Outgoing.

#### Mirroring In (Doppel → XSOAR)

When incidents are mirrored into Cortex XSOAR from Doppel:

1. Any changes in Doppel alerts (mirroring incoming fields) will be reflected in Cortex XSOAR incidents.
2. When Doppel revives an alert — moves it back into an active queue such as Doppel Review or Actioned, for example when a taken-down domain comes back online — a closed Cortex incident is automatically reopened so the revival is not missed. The reopening process only occurs on a queue transition that occurred after the incident's last sync, so incidents closed by an analyst are not reopened by unrelated alert activity.
3. If Doppel refuses the search for modified alerts as too large (HTTP 422 *result_window_exceeded*, for example after mirroring was paused for a long time), the integration reads the changes in smaller time ranges within the same mirroring cycle.

**Supported Fields**

The following fields are mirrored:

1. Doppel Queue State – Indicates the queue where the alert is currently assigned.
2. Doppel Entity State – Represents the status of the alert.
3. Audit Log History – A record of all changes made to the alert.

#### Mirroring Out (XSOAR → Doppel)

When incidents are mirrored out from Cortex XSOAR to Doppel. Currently, the Mirror-out feature updates the Doppel Alert queue to an archived state upon XSOAR incident closure. We intend to extend this capability in future releases to provide more comprehensive mirroring.

**Supported Fields**

The following fields are mirrored:

1. Doppel Queue State – Indicates the queue where the alert is currently assigned.
2. Close Notes – When an incident is closed with close notes, the notes are sent to Doppel and recorded as a comment on the alert.

**Data sharing note:** Closing an incident sends its analyst-authored close notes to the Doppel platform as an alert comment, where they are visible to anyone with access to the alert in Doppel. If your close notes may contain sensitive internal information, review them before closing, or remove the **closeNotes** mapping from the **Doppel Outgoing_Mapper** to disable this behavior.

#### Configuration Steps

To enable incident mirroring between Cortex XSOAR incidents and Doppel alerts:

1. Enable *Fetching incidents* in your instance configuration.
2. In the *Mirroring Direction* integration parameter, select in which direction the incidents should be mirrored:

    | **Option** | **Description** |
    | --- | --- |
    | None | Turns off incident mirroring. |
    | Incoming | Any changes in Doppel alerts (mirroring incoming fields) will be reflected in Cortex XSOAR incidents. |
    | Outgoing | Mirroring out will only update queue state in Doppel alerts (outgoing mirrored fields). |
    | Incoming And Outgoing | Changes in Cortex XSOAR incidents and Doppel alerts will be reflected in both directions. |

Newly fetched incidents will be mirrored in the chosen direction. However, this selection does not affect existing incidents.

**Important Note:** To ensure the mirroring works as expected, mappers are required, both for incoming and outgoing, to map the expected fields in Cortex XSOAR and Doppel.

<~PLATFORM>

## License Requirements

The following configuration parameters require one of these licenses: **Cortex XSIAM** or **Agentix**:

- Fetch incidents

</~PLATFORM>
