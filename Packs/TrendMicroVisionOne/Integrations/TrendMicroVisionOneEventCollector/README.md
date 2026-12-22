**Important:** This integration is supported by Palo Alto Networks.

Palo Alto Networks TrendAI Vision One™ Event Collector integration for Cortex XSIAM collects the Workbench, Observed Attack Techniques, Search Detections and Audit logs.
TrendAI Vision One™ is a purpose-built threat defense platform that provides added value and new benefits beyond XDR solutions, allowing you to see more and respond faster. Providing deep and broad extended detection and response (XDR) capabilities that collect and automatically correlate data across multiple security layers—email, endpoints, servers, cloud workloads, and networks—TrendAI Vision One™ prevents the majority of attacks with automated protection.

## Configure TrendAI Vision One™ Event Collector on Cortex XSIAM

1. Navigate to **Settings** > **Configurations** > **Data Collection** > **Automation & Feed Integrations**.
2. Search for TrendAI Vision One™ Event Collector.
3. Click **Add instance** to create and configure a new integration instance.

| **Parameter**                                                                    | **Description**                                                                                                                                                                                                   | **Required** |
|----------------------------------------------------------------------------------|-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|--------------|
| Your server URL                                                                  | The API endpoint to the TrendAI Vision One™ instance, see domains list: <https://automation.trendmicro.com/xdr/Guides/First-Steps-Toward-Using-the-APIs>                                                         | True         |
| TrendAI Vision One™ API Key                                                   | The TrendAI Vision One™ API Key. Refer to the help section or to the information below on how to retrieve the API key.                                                                                         | False        |
| The maximum number of events per fetch                                           | The maximum number of events to fetch every time fetch is executed for each specified log type \(Workbench, Observed Attack Techniques, Search Detections and Audit logs\).                                       | False        |
| Observed attack techniques and Search detections logs date-time range (hours)    | Defines the date-range (hours) in each API call that retrieves observed attack techniques and search detections logs. Used mainly to prevent timeouts by looping over large amount of logs.  Default is 24 hours. | False        |
| First fetch timestamp (&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days) | The first fetch time, since when to start fetching events                                                                                                                                                         | False        |
| Log types to fetch                                                               | To maximize scalability, it is recommended to configure one type per instance. Default value is Workbench, Observed Attack Techniques, Search Detections, Audit.                                                  | False        |
| Fetch events                                                                     |                                                                                                                                                                                                                   | False        |
| Trust any certificate (not secure)                                               |                                                                                                                                                                                                                   | False        |
| Use system proxy settings                                                        |                                                                                                                                                                                                                   | False        |

4. Click **Test** to validate the URLs, token, and connection.

***
This integration fetches the following logs/alerts from TrendAI Vision One™ and requires the following permissions:

| **Log Type**                    | **Action Role Permission Required** | **API Documentation**                                                                                |
|---------------------------------|-------------------------------------|------------------------------------------------------------------------------------------------------|
| Workbench Logs                  | Workbench                           | <https://automation.trendmicro.com/xdr/api-v3#tag/Workbench>                                           |
| Observed Attack Techniques Logs | Observed Attack Techniques          | <https://automation.trendmicro.com/xdr/api-v3#tag/Observed-Attack-Techniques>                          |
| Search Detection Logs           | Search                              | <https://automation.trendmicro.com/xdr/api-v3#tag/Search/paths/~1v3.0~1search~1detections/get>         |
| Audit Logs                      | Audit Logs                          | <https://automation.trendmicro.com/xdr/api-v3#tag/Audit-Logs>                                          |

***
You can then create a user account and generate an API key to be used for the Cortex XSIAM integration by following these steps in TrendAI Vision One™.

1. Navigate to **Administration** > **User Accounts**.
2. Click **Add Account**.
3. Fill in the **Add Account** details assigning the role you created in the previous step and choosing **APIs only** as the access level.
4. Complete the account creation process by following the steps in the email you receive.
5. This will generate an **Authentication token** that can then be used to configure the Cortex XSIAM integration.

***
**Built-in Roles:**
TrendAI Vision One™ has built-in roles with fixed permissions that Master Administrators can assign to accounts.

The following table provides a brief description of each role.

| **Role**                          | **Description**                                                                                               |
|-----------------------------------|---------------------------------------------------------------------------------------------------------------
| Master Administrator              | Can access all apps and TrendAI Vision One™ features.                                                            |
| Operator (formerly Administrator) | Can configure system settings and connect products.                                                           |
| Auditor                           | Has "View" access to specific TrendAI Vision One™ apps and features.                                             |
| Senior Analyst                    | Can investigate XDR alerts, take response actions, approve managed XDR requests, and manage detection models. |
| Analyst                           | Can investigate XDR alerts and take response actions.                                                         |

### API Limitations

* You cannot retrieve audit logs that are older than 180 days. Therefore, if setting a first fetch that is more than 180 days, for audit logs it will be a maximum of 180 days.
* For API rate limits, refer [here](https://automation.trendmicro.com/xdr/Guides/API-Request-Limits)
* Observed Attack Techniques Logs and Search Detection Logs are fetched from the newest to the oldest as its the logs are returned in descending order from the api.
* For Observed Attack Techniques Logs and Search Detection Logs it is possible that the limit will be exceeded due to api limitations.
* A single Search Detections query cannot be paged past 100,000 records. The next page returns *Error in API call [400] - Bad Request (6000408)*.

### Reliability and fetch behavior

* **Automatic retry with backoff:** transient failures (HTTP *500*, *502*, *503* and *504*, dropped connections and read timeouts) are retried automatically with exponential backoff and jitter, so a short-lived API outage does not abort an entire fetch round.
* **Page size handling:** the *maximum number of events per fetch* is mapped to the closest valid page size accepted by the API. For Observed Attack Techniques logs the accepted values are *50*, *100* and *200*; for Search Detections logs they are *50*, *100*, *500*, *1000* and *5000*. When the fetch-timeout backoff reduces the limit, the resulting value is clamped to a valid page size.
* **Per-log-type checkpoints:** each log type is sent to Cortex XSIAM and checkpointed as soon as it is fetched, instead of accumulating all types and sending them at the end. If one log type fails, the others keep their progress and the failed type resumes from its last saved checkpoint on the next run.
* **Fetch-timeout backoff:** if a fetch round reaches the execution timeout, the next round halves the page size and is scheduled *30* seconds later, so the collector catches up on a large backlog instead of re-scanning overlapping time windows.
* **Search Detections time windows:** each Search Detections query covers a bounded time window (60 minutes at first) so it stays below the 100,000 records limit. When a window is fully fetched, the next window is sized from the number of records in the previous one, between 1 minute and 24 hours, and grows to at most twice the previous window. If a query still reaches the limit, the collector drops its pagination link and starts again from the last checkpoint with a window half the size. Events already fetched from the dropped query can be fetched again, so a few duplicates are possible in that case. If the window is already 1 minute and still holds more than 100,000 records, the collector logs an error and skips the unfetched part of that minute.
* **User-Agent header:** all API requests include a *User-Agent* header identifying the integration (for example *TMV1CortexXSOAREventCollector/4.6.0*), so traffic from this collector can be traced in TrendAI Vision One™.

## Commands

You can execute these commands from the Cortex XSIAM CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### trend-micro-vision-one-get-events

***
Returns a list of logs.

#### Base Command

`trend-micro-vision-one-get-events`

#### Input

| **Argument Name**  | **Description**                                                                                                                                                    | **Required** |
|--------------------|--------------------------------------------------------------------------------------------------------------------------------------------------------------------|-------------|
| limit              | The maximum number of logs to retrieve. Default is 50.                                                                                                             | Optional    |
| from_time          | From which time to retrieve the log(s) in ISO8601 format. For example yyyy-MM-ddThh:mm:ssZ in UTC.                                                                 | Required    |
| to_time            | To which time to retrieve the log(s) in ISO8601 format. Defaults to the current time if not provided. For example yyyy-MM-ddThh:mm:ssZ in UTC.                     | Optional    |
| should_push_events | Whether to push the fetched events to Cortex XSIAM or not. Possible values are: false, true. Default is false.                                                     | Optional    |
| log_type           | Comma-separated list of log-types to retrieve, options are audit, observed_attack_techniques, search_detections and workbench. Default is to retrieve all of them. | Optional    |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| TrendMicroVisionOne.Events | Unknown | TrendAI Vision One™ events. |
