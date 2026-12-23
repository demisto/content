Collects configuration changes, network events, API requests and appliance security events from Cisco Meraki into Cortex XSIAM.

This is the default integration for this content pack when configured by the Data Onboarder in Cortex XSIAM.

## Configure Cisco Meraki Event Collector (Standard Connector) in Cortex

This integration is configured from the Cisco Meraki Standard Connector page. Authentication (OAuth 2.0 or API key) and the endpoint region are managed by the connector.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### cisco-meraki-get-events

***
Gets events from Cisco Meraki. Use this command for development and debugging only, as it may produce duplicate events, exceed API rate limits, or disrupt the fetch mechanism.

#### Base Command

`cisco-meraki-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| event_types | Comma-separated event types to get. Default is all event types. Possible values are: Configuration changes, Network events, API requests, Appliance security events. | Optional |
| limit | The maximum number of events to return per event type. Default is 10. | Optional |
| start_time | The start time to get events from (organization-level event types). Default is 1 hour ago. | Optional |
| end_time | The end time to get events until (organization-level event types). Default is now. | Optional |
| should_push_events | Whether to push the events to Cortex XSIAM. Possible values are: true, false. Default is false. | Required |

#### Context Output

There is no context output for this command.
