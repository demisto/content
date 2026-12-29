Collects Asana audit log events, including login events, into Cortex. Configured from the Asana connector, using the connector's Service Account token.

This integration was integrated and tested with version 1.0 of the Asana API.

## Before you start

- The Asana organization must be on **Enterprise+**, **Legacy Enterprise**, or **Enterprise** with the **Compliance Management** add-on. Asana provides the Audit Log API only on these plans.
- The token must belong to an Asana **Service Account**. In the Asana Admin Console, go to **Apps** > **Service accounts**, add a service account, and copy its token. The Audit Log API does not accept personal access tokens of regular users.
- Under **Permission scopes**, give the Service Account the **Audit Logs** scope, or **Full Permissions**. To collect from every organization (Workspace GIDs left empty), it needs **Full Permissions**, because listing workspaces is a standard API endpoint. Security Posture and Identity Posture require Full Permissions.
- Asana keeps audit log events for 90 days. Events older than 90 days cannot be collected.

## Configure Asana Event Collector

This integration runs only through the **Asana** connector. In the connector, enter the Service Account token in the connection and enable **Log Collection**. The token is shared with Security Posture and Identity Posture.

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The Asana server URL. Default is `https://app.asana.com`. Set on the connector's Connection step, and used by Log Collection only: Security Posture and Identity Posture are not affected. | False |
| Workspace GIDs | A comma-separated list of Asana workspace or organization IDs (GIDs) to collect audit log events from. Leave empty to collect from every organization the Service Account can access. | False |
| The maximum number of events per fetch | The maximum number of audit log events to collect in each fetch, from 100 to 1000. When several workspaces are in scope, the number is split between them, and every workspace gets at least 100 events. Any remainder is collected on the following fetch. Default is 1000. | False |

The fetch interval and the log level are set in the connector's Log Collection configuration.

## Fetched events

- The collector reads `GET /workspaces/{workspace_gid}/audit_log_events` for every workspace in scope and stores the events in the `asana_asana_raw` dataset. The `_time` field is the event's `created_at`.
- When **Workspace GIDs** is empty, the workspaces in scope are the organizations returned by `GET /workspaces`. Personal workspaces are skipped, because Asana provides audit logs for organizations only.
- The first fetch collects events created from that moment on. Later fetches continue from the saved Asana offset, so events are not collected twice.
- When Asana rate-limits a request, the fetch stops and continues on the next fetch. When one workspace fails, the other workspaces are still fetched.

## Commands

The `asana-get-events` command is used for developing and debugging, and can create duplicate events when `should_push_events` is true.

### asana-get-events

***
Gets audit log events from Asana.

#### Base Command

`asana-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| should_push_events | Set this argument to true to create events, otherwise the command only displays them. Possible values are: true, false. Default is false. | Optional |
| limit | The maximum number of events to return, across all workspaces. Default is 10. | Optional |
| start_at | Return events created at this time or later. Supports ISO 8601 (for example 2026-12-01T09:00:00Z) or a relative time (for example 1 hour, 2 days). Default is 1 hour. | Optional |
| end_at | Return events created before this time. Supports ISO 8601 (for example 2026-12-01T10:00:00Z) or a relative time (for example 1 hour). Default is no end time. | Optional |
| workspace_ids | A comma-separated list of workspace GIDs to read events from. Default is the Workspace GIDs parameter of the instance. | Optional |

#### Context Output

There is no context output for this command.
