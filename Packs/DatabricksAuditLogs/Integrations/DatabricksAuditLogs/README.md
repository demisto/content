Collects Databricks audit events, including login events, from the `system.access.audit` system table into Cortex, using the SQL Statement Execution API.
This integration is available only on the Cortex Platform. Configure it from the **Databricks** connector, under the **Log Collection and Threat Detection** capability, where the Personal Access Token is entered in the connector's connection. You can also create an instance from the integration settings, and enter the Personal Access Token in the instance. The events are stored in the `databricks_databricks_raw` dataset.

## Prerequisites

1. Enable Unity Catalog on the workspace, and enable the `system.access` system schema.
2. **Databricks Workspace URL**: the first part of the address in your browser when you are logged in to the workspace, for example `https://<workspace>.cloud.databricks.com`.
3. **Warehouse ID**: pick the SQL warehouse that runs the audit query.
   1. In the left sidebar, click **SQL Warehouses**.
   2. Click the warehouse you want to use (for example, **Serverless Starter Warehouse**).
   3. Copy the ID shown in parentheses after the warehouse name, for example `Serverless Starter Warehouse (ID: abc123def4567890)`.
4. **Personal Access Token**: create it with the `sql` scope (or with no scope restriction), which allows it to call the SQL Statement Execution API.
   1. In your workspace, click your username in the upper-right corner and choose **Settings**.
   2. In the left menu, click **Developer**.
   3. Next to **Access tokens**, click **Manage**.
   4. Create a new token: give it a description and a lifetime, then copy the value right away. You can't view it again later.
5. Give the user or service principal that owns the token:
   - The **CAN USE** permission on the warehouse, which allows it to run queries.
   - Unity Catalog permission to read `system.access.audit`.
   - (Optional) To include the SQL-definition keys in `request_params` (`function_info`, `view_definition`, `definition_json`, `managed_definition`), make the token owner an account admin or a member of the account-level `databricks_pii_access` group. Without this, those keys are left out of the events; all other fields are collected normally.

Most audit events are available only in the region of their workspace, while account-level events are global. To cover several regions, configure one instance per region, using a warehouse in that region, and keep **Collect account-level events** enabled on exactly one of those instances.

## Configure Databricks Audit Logs in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Databricks Workspace URL | The workspace host, for example `https://<workspace>.cloud.databricks.com`. | True |
| Personal Access Token | The personal access token with the `sql` scope (or with no scope restriction). Required when you create the instance from the integration settings. Leave empty when you create the instance from the Databricks connector, where you enter the token in the connection. | False |
| Warehouse ID | The ID of the SQL warehouse that runs the audit query. | True |
| Trust any certificate (not secure) | | False |
| Use system proxy settings | | False |
| Fetch events | | False |
| The maximum number of events per fetch | The upper bound on the number of rows read per fetch. Any remainder is collected on the following fetch. Default: 10000. | False |
| Collect account-level events | Whether to collect account-level events (`workspace_id` 0), which are global. When you configure one instance per region, enable this on exactly one of them. Default: cleared. | False |
| Events Fetch Interval | | False |

## How events are collected

Each fetch runs the audit query as a SQL statement on the configured warehouse:

1. Submit the query (`POST /api/2.0/sql/statements`), waiting up to 50 seconds for it to finish.
2. If it is still running, poll its status (`GET /api/2.0/sql/statements/{statement_id}`).
3. Download any further result chunks (`GET /api/2.0/sql/statements/{statement_id}/result/chunks/{chunk_index}`).

Each fetch makes at most 9 calls (1 submit plus up to 8 poll or chunk calls). If the statement is still running when the budget is used up, it is cancelled and the next fetch retries from the same checkpoint.

The checkpoint is the `event_time` and `event_id` of the last event sent. Each fetch resumes strictly after that event in `(event_time, event_id)` order, so no event is sent twice. Events that Databricks writes to the table more than 15 minutes after they occur are not collected. Each fetch reads events up to 15 minutes before the fetch time. The first fetch reads the minute that ends 15 minutes ago. When a fetch finds no events, the checkpoint moves forward to the end of that fetch's window.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### databricks-get-events

***
Gets audit events from the `system.access.audit` table. Use this command for development and debugging only, as it may produce duplicate events, exceed API rate limits, or disrupt the fetch mechanism.

#### Base Command

`databricks-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| should_push_events | Whether to create events. Otherwise, the command only displays them. Possible values are: true, false. Default is false. | Optional |
| limit | The maximum number of events to return. Default is 10. | Optional |
| start_time | The start time from which to return events. The command supports ISO 8601 (for example, 2026-10-28T09:00:00Z) or a relative time (for example, 1 hour, 2 days). The default start time is 16 minutes ago. | Optional |
| end_time | The time before which to return events. The command supports ISO 8601 (for example, 2026-10-28T10:00:00Z) or a relative time (for example, 15 minutes). The default end time is 15 minutes ago, because Databricks writes audit events to the table late. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!databricks-get-events limit=5 start_time="1 hour"```

#### Human Readable Output

A table titled **Databricks Audit Events**, with one column per result column and one row per event.

## Troubleshooting

### Events arrive late or are missing

Databricks writes rows to the `system.access.audit` table several minutes after the event occurs, so events reach Cortex about 15 minutes after they occur. Each fetch reads only events that are at least 15 minutes old. An event that Databricks writes more than 15 minutes after it occurs is not collected.

### Account-level events are duplicated

Account-level events (`workspace_id` 0) belong to the whole Databricks account, so every instance that has **Collect account-level events** enabled collects them. When you configure one instance per region, enable this parameter on exactly one of them.
