Collect OpenAI Audit logs from the OpenAI API Platform. The OpenAI Standard Connector configures this integration automatically. Do not configure it directly. Set it up from the connector page instead.

## Configure OpenAI API Platform Event Collector (Standard Connector) in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The base URL for the OpenAI API Platform. | True |
| Admin API Key | The OpenAI Admin API key used to collect OpenAI Audit logs. | False |
| Trust any certificate (not secure) | Whether to bypass TLS certificate validation. Not recommended for production use. | False |
| Use system proxy settings | Whether to route requests through the system HTTPS proxy configured on the server. | False |
| Maximum number of OpenAI Audit events per fetch | The maximum number of Audit events to return per fetch. | False |
| Fetch events |  | False |
| Events Fetch Interval |  | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### openai-get-events

***
Manually retrieves OpenAI Audit log events from OpenAI. Use this command only for development and debugging, because it might produce duplicate events, exceed API rate limits, or disrupt the fetch mechanism.

#### Base Command

`openai-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| event_type | A comma-separated list of event types to retrieve. If you do not specify a value, the command uses OpenAI Audit logs. Possible values are: OpenAI Audit logs. | Optional |
| limit | The maximum number of events to return per stream. Default is 50. | Optional |
| start_time | The lookback start time for the fetch, in ISO 8601 format or as a relative time (for example, 3 days ago or 2099-01-01T00:00:00Z). | Optional |
| should_push_events | Whether Cortex also ingests the retrieved events. Possible values are: true, false. Default is false. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| OpenAI.Event.id | String | The unique identifier of the event. |
| OpenAI.Event._event_type | String | The upstream event_type for Compliance events. This value is empty for Audit events. |
| OpenAI.Event.source_log_type | String | The source log type used by downstream parsing rules. |
| OpenAI.Event._time | Date | The event timestamp in ISO 8601 format. |
