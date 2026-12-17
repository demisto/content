Collects sampled request log records from the Fastly Log Explorer API and ingests them into Cortex XSIAM for security monitoring, investigation, analytics, and detection.

## Prerequisites

### Authentication

The integration authenticates with a Fastly API token. The token is sent in the `Fastly-Key` HTTP header on every request. No token-exchange or OAuth flow is used.

### Permissions

- The endpoint requires an API token with at least Engineer permissions. The token must be created by (or assigned to) a user or service account holding at least the Engineer role.
- The principal that creates the token must have access to the target service, and the **Log Explorer & Insights** product must be enabled on the account. Log Explorer only returns data for accounts where it is available.
- Either a **User (personal) API token** or an **Automation token** (service account) works. An Automation token is recommended for an unattended collector because it is not tied to a person's account lifecycle.

For more details, see the [Fastly API authentication reference](https://www.fastly.com/documentation/reference/api/auth-tokens/).

### Get an API token and the Service ID

To obtain a Fastly API token for the collector:

1. Log in to the Fastly web interface.
2. Go to **Account** → **Personal API tokens** (or **Automation tokens** for a service account).
3. Create a token with the required role on the service(s) whose logs will be collected (see Permissions).
4. Copy the token value. You enter it in the **API Token** parameter.
5. Note the **Service ID** of the Fastly service whose Log Explorer data will be collected. You find it in the service configuration in the Fastly web interface. You enter it in the **Service ID** parameter.

## Configure Fastly Log Explorer in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The API base URL. This is a single global endpoint with no regional variants. Default is <https://api.fastly.com>. | True |
| API Token | The Fastly API token, sent in the Fastly-Key header. | True |
| Service ID | The Fastly service ID whose Log Explorer records are collected. | True |
| Trust any certificate (not secure) | Whether to trust any certificate. This is not secure. | False |
| Use system proxy settings | Whether to use the system proxy settings for the connection. | False |
| Fetch events | Whether to collect events from Fastly Log Explorer. | False |
| Events Fetch Interval | The time between event fetch runs. Default is 1. | False |
| Maximum number of events per fetch | The maximum number of events to collect in one fetch run. Default is 1000. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### fastly-log-explorer-get-events

***
Retrieves log records from the Fastly Log Explorer API. Use this command for development and debugging only, as it may produce duplicate events, exceed API rate limits, or disrupt the fetch mechanism.

#### Base Command

`fastly-log-explorer-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| start_time | The inclusive start time of the logs to retrieve. Supports relative time \(e.g., "3 hours ago"\) or ISO 8601 format \(e.g., "2026-01-01T00:00:00Z"\). Default is 1 minute ago. | Optional |
| end_time | The exclusive end time of the logs to retrieve. Supports relative time \(e.g., "3 hours ago"\) or ISO 8601 format \(e.g., "2026-01-01T00:00:00Z"\). Default is now. | Optional |
| limit | The maximum number of events to retrieve. Default is 10. | Optional |
| should_push_events | Whether to push events to Cortex XSIAM \(for Cortex XSIAM tenants only\). Possible values are: true, false. Default is false. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!fastly-log-explorer-get-events start_time="2026-01-01T00:00:00Z" end_time="2026-01-01T01:00:00Z" limit=10 should_push_events=false```

## Known Limitations

- Log Explorer provides sampled logs. It does not contain every request that the Fastly service processed, so it is not equivalent to Fastly Real-Time Log Streaming.
