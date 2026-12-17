## Overview

Collects sampled request log records from the Fastly Log Explorer API and ingests them into Cortex XSIAM for security monitoring, investigation, analytics, and detection.

## Prerequisites

### Obtain a Fastly API token

1. Log in to the Fastly web interface.
2. Go to **Account** → **Personal API tokens** (or **Automation tokens** for a service account).
3. Create a token with the required role on the service(s) whose logs will be collected (see **Required permissions** below).
4. Copy the token value. It is supplied to the integration and sent in the Fastly-Key HTTP header on every request.
5. Note the **Service ID** of the Fastly service whose Log Explorer data will be collected (found in the service configuration in the Fastly web interface).

### Required permissions

- **Token permissions:** the endpoint requires an API token with at least Engineer permissions. The token must be created by (or assigned to) a user or service account holding at least the Engineer role.
- **User and account access:** the token-creating principal must have access to the target service, and the **Log Explorer & Insights** product must be enabled on the account (Log Explorer only returns data for accounts where it is available).
- **Token type:** either a User (personal) API token or an Automation token (service account) works. An Automation token is recommended for an unattended collector because it is not tied to a person's account lifecycle.

For more details, see the [Fastly API authentication reference](https://www.fastly.com/documentation/reference/api/auth-tokens/).

## Configure Fastly Log Explorer in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The API base URL. This is a single global endpoint, with no regional variants. Default is <https://api.fastly.com>. | True |
| API Token | The Fastly API token, sent in the Fastly-Key HTTP header on every request. | True |
| Service ID | The Fastly service ID whose Log Explorer records are collected. | True |
| Use system proxy settings | Whether to use the system proxy settings for the connection to the API. | False |
| Trust any certificate (not secure) | Whether to trust any certificate, including self-signed ones. This is not secure. | False |
| Fetch events | Whether to fetch events from the Fastly Log Explorer API. | False |
| Events Fetch Interval | The time between event fetches, in minutes. Default is 1. | False |
| The maximum number of events per fetch | The maximum number of events to fetch in one fetch run. The collector requests 100 events per API call and makes up to 10 calls per fetch. The highest allowed value is 1000. Default is 1000. | False |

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
| start_time | The start of the time range for which to retrieve log records. Supports relative time (e.g., "3 hours ago") or ISO 8601 format (e.g., "2025-12-01T00:00:00Z"). | Required |
| end_time | The end of the time range for which to retrieve log records. Supports relative time (e.g., "1 hour ago") or ISO 8601 format (e.g., "2025-12-01T00:00:00Z"). Default is now. | Optional |
| limit | The maximum number of log records to retrieve. Default is 50. | Optional |
| should_push_events | Whether to push the retrieved events to Cortex XSIAM. Possible values are: true, false. Default is false. | Optional |

#### Context Output

There is no context output for this command.

#### Command example

```!fastly-log-explorer-get-events start_time="3 hours ago" limit=10 should_push_events=false```
