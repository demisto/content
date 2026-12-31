## Overview

Fastly is a cloud edge platform and content delivery network (CDN) providing content delivery, security, and edge computing services. The Fastly Log Explorer API provides programmatic access to sampled request log records collected by Fastly, which are ingested into Cortex XSIAM for security monitoring, investigation, analytics, and detection.

## Prerequisites

### Obtain a Fastly API token

To obtain a Fastly API token for the collector:

1. Log in to the Fastly web interface.
2. Go to **Account** → **Personal API tokens** (or **Automation tokens** for a service account).
3. Create a token with at least the Engineer role on the service(s) whose logs will be collected.
4. Copy the token value. It is supplied to the integration as the **API Token** parameter and is sent in the `Fastly-Key` HTTP header on every request.
5. Note the **Service ID** of the Fastly service whose Log Explorer data will be collected (found in the service configuration in the Fastly web interface).

### Required permissions

- **Token permissions (from the Log Explorer API reference):** The endpoint requires an **API token with at least Engineer permissions**. The token must be created by (or assigned to) a user/service account holding at least the Engineer role.
- **User/account access:** The token-creating principal must have access to the target service, and the **Log Explorer & Insights** product must be enabled on the account (Log Explorer only returns data for accounts where it is available).
- **Token type:** Either a **User (personal) API token** or an **Automation token** (service account) works. An Automation token is recommended for an unattended collector because it is not tied to a person's account lifecycle.

See the [Fastly API authentication reference](https://www.fastly.com/documentation/reference/api/auth-tokens/).

## Configure Fastly Log Explorer in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The base URL of the Fastly API. Default is <https://api.fastly.com>. | True |
| API Token | The Fastly API token, sent in the Fastly-Key header. | True |
| Service ID | The ID of the Fastly service whose Log Explorer records are collected. | True |
| Use system proxy settings | Whether to use the system proxy settings. | False |
| Trust any certificate (not secure) | Whether to trust any certificate, which is not secure. | False |
| Fetch events | Whether to fetch events from the Fastly Log Explorer API. | False |
| Events Fetch Interval | The interval between event fetches. Default is 1. | False |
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
| start_time | The inclusive start time of the logs to query, in RFC 3339 format (e.g., 2026-09-14T12:37:00Z). | Required |
| end_time | The exclusive end time of the logs to query, in RFC 3339 format (e.g., 2026-09-14T12:38:00Z). | Required |
| limit | The maximum number of events to return. Default is 50. | Optional |
| should_push_events | Whether to push the events to Cortex XSIAM (for Cortex XSIAM tenants only). Possible values are: true, false. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| FastlyLogExplorer.Event.client_as_number | Number | The autonomous system (AS) number of the client. |
| FastlyLogExplorer.Event.client_browser_name | String | The name of the browser in use on the client device. |
| FastlyLogExplorer.Event.client_browser_version | String | The version of the browser in use on the client device. |
| FastlyLogExplorer.Event.client_country_code | String | The two-letter ISO 3166-1 country code for the client. |
| FastlyLogExplorer.Event.client_device_type | String | The type of the client's device. |
| FastlyLogExplorer.Event.client_os_name | String | The name of the operating system installed on the client device. |
| FastlyLogExplorer.Event.client_region | String | The client's country subdivision code, as found in ISO 3166-2. |
| FastlyLogExplorer.Event.customer_id | String | The ID of the Fastly customer that owns the service. |
| FastlyLogExplorer.Event.fastly_pop | String | The name of the Fastly POP that served this request. |
| FastlyLogExplorer.Event.is_cache_hit | Boolean | Whether this request was fulfilled from cache. |
| FastlyLogExplorer.Event.is_edge | Boolean | Whether the request was handled by a Fastly edge POP. |
| FastlyLogExplorer.Event.is_shield | Boolean | Whether the request was handled by a Fastly shield POP. |
| FastlyLogExplorer.Event.meta | Unknown | The meta object of the log record. |
| FastlyLogExplorer.Event.origin_host | String | The name of the origin host that served this request. |
| FastlyLogExplorer.Event.request_host | String | The name of the request host used for this request. |
| FastlyLogExplorer.Event.request_method | String | The HTTP method sent by the client, such as "GET" or "POST". |
| FastlyLogExplorer.Event.request_path | String | The URL path supplied for this request. |
| FastlyLogExplorer.Event.request_protocol | String | The HTTP protocol version in use for this request, for example HTTP/1.1. |
| FastlyLogExplorer.Event.response_bytes_body | Number | The body bytes sent to the client in the response. |
| FastlyLogExplorer.Event.response_bytes_header | Number | The header bytes sent to the client in the response. |
| FastlyLogExplorer.Event.response_content_length | Number | The total bytes sent to the client in the response. |
| FastlyLogExplorer.Event.response_content_type | String | The content type of the response sent to the client. |
| FastlyLogExplorer.Event.response_reason | String | The HTTP reason phrase returned for this request, if any. |
| FastlyLogExplorer.Event.response_state | String | The state of the request, with optional suffixes describing special cases. |
| FastlyLogExplorer.Event.response_status | Number | The HTTP response code returned for this request. |
| FastlyLogExplorer.Event.response_time | Number | The time since the request started, in seconds. |
| FastlyLogExplorer.Event.response_x_cache | String | The indicator of whether the request was a HIT or a MISS. |
| FastlyLogExplorer.Event.service_id | String | The ID of the service that received the request. |
| FastlyLogExplorer.Event.timestamp | Date | The timestamp of the request, in ISO 8601 format (e.g., 2026-09-14T12:37:00Z). |
| FastlyLogExplorer.Event._time | Date | The event time in the format sent to Cortex XSIAM, in ISO 8601 format (e.g., 2026-09-14T12:37:00Z). |
| FastlyLogExplorer.Event.source_log_type | String | The source log type of the event. |

#### Command example

```!fastly-log-explorer-get-events start_time="2026-01-01T00:00:00Z" end_time="2026-01-01T00:01:00Z" limit=50 should_push_events=false```
