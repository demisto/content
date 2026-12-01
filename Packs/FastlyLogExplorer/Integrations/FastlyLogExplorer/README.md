## Overview

Collects sampled request log records from the Fastly Log Explorer API and ingests them into Cortex XSIAM for security monitoring, investigation, analytics, and detection.

## Prerequisites

### Obtain a Fastly API token

To obtain a Fastly API token for the collector:

1. Log in to the Fastly web interface.
2. Go to **Account** → **Personal API tokens** (or **Automation tokens** for a service account).
3. Create a token with the required role on the service(s) whose logs will be collected (see **Required permissions** below).
4. Copy the token value. You supply it to the integration in the **API Token** parameter.
5. Note the **Service ID** of the Fastly service whose Log Explorer data will be collected (found in the service configuration in the Fastly web interface).

### Required permissions

- **Token permissions:** the endpoint requires an **API token with at least Engineer permissions**. The token must be created by (or assigned to) a user/service account holding at least the Engineer role.
- **User/account access:** the token-creating principal must have access to the target service, and the **Log Explorer & Insights** product must be enabled on the account (Log Explorer only returns data for accounts where it is available).
- **Token type:** either a **User (personal) API token** or an **Automation token** (service account) works; an Automation token is recommended for an unattended collector because it is not tied to a person's account lifecycle.

See the [Fastly API authentication reference](https://www.fastly.com/documentation/reference/api/auth-tokens/).

## Configure Fastly Log Explorer in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | Default is <https://api.fastly.com>. | True |
| API Token |  | True |
| Service ID | The Fastly service ID whose Log Explorer records are collected. | True |
| Use system proxy settings |  | False |
| Trust any certificate (not secure) |  | False |
| Fetch events |  | False |
| Events Fetch Interval | Default is 1. | False |
| The maximum number of events per fetch | Default is 1000. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### fastly-log-explorer-get-events

***
Retrieves log records from the Fastly Log Explorer API. This command is used for developing/ debugging and is to be used with caution, as it can create events, leading to events duplication and API request limitation exceeding. This command is not supported on XSOAR. Use this command for development and debugging only, as it may produce duplicate events, exceed API rate limits, or disrupt the fetch mechanism.

#### Base Command

`fastly-log-explorer-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| start_time | The time from which to start retrieving events. Supports relative time (e.g., "3 hours ago") or ISO 8601 format (e.g., "2025-12-01T00:00:00Z"). | Optional |
| end_time | The time at which to stop retrieving events. Supports relative time (e.g., "3 hours ago") or ISO 8601 format (e.g., "2025-12-01T00:00:00Z"). | Optional |
| limit | The maximum number of events to retrieve. Default is 10. | Optional |
| should_push_events | Whether to push the events to Cortex XSIAM (for Cortex XSIAM tenants only). Possible values are: true, false. Default is false. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!fastly-log-explorer-get-events limit=10 should_push_events=false```

#### Command example

```!fastly-log-explorer-get-events start_time="2026-01-25T00:00:00Z" end_time="2026-01-25T00:05:00Z" limit=50 should_push_events=false```

## Known Limitations

- Log Explorer provides sampled logs and is not equivalent to Fastly Real-Time Log Streaming.
