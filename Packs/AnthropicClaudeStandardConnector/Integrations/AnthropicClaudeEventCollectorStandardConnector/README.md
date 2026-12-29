The Claude connector configures this integration automatically. Do not configure this integration directly. Set it up from the connector page instead.

This integration collects the Anthropic Compliance API Activity Feed into the *anthropic_claude_raw* dataset when **Log Collection** is enabled on the Claude connector. It authenticates with the Anthropic Compliance Access Key. The Compliance actions run in the **Anthropic Claude Compliance (Standard Connector)** integration, and the Claude model commands run in the **Anthropic Claude Messages (Standard Connector)** integration, both in the same pack.

It shares its code with the other Anthropic Claude integrations through the `AnthropicClaudeApiModule`.

<~XSIAM>

## Configure Anthropic Claude Event Collector (Standard Connector) in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The Anthropic API base URL. Defaults to <https://api.anthropic.com/>. | True |
| Compliance Access Key | The Anthropic Compliance Access Key \(sk-ant-api01-...\) used to collect the Activity Feed events. | False |
| Use system proxy settings | Whether to route requests through the system HTTPS proxy configured on the server. | False |
| Trust any certificate (not secure) | Bypass TLS certificate validation. Not recommended for production use. | False |
| Fetch events |  | False |
| Activity types | A comma-separated list of Activity Feed types to narrow the feed \(for example, user.login,chat.created\). Leave empty to fetch all activity types. For the available activity types, see <https://platform.claude.com/docs/en/api/compliance/activities/list>. | False |
| Maximum number of events per fetch | The maximum number of events to fetch per cycle. | False |
| Events Fetch Interval |  | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### claude-get-events

***
Manually retrieves Activity Feed events from the Anthropic Compliance API for testing and troubleshooting. Use this command for development and debugging only, as it may produce duplicate events, exceed API rate limits, or disrupt the fetch mechanism.

#### Base Command

`claude-get-events`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| limit | The maximum number of events to retrieve. Default is 50. | Optional |
| should_push_events | Whether to push the events to Cortex XSIAM. Possible values are: true, false. Default is false. | Optional |
| activity_types | A comma-separated list of Activity Feed types to narrow the feed. | Optional |
| start_time | The RFC 3339 lower bound (inclusive) on event creation date and time (for example, 2025-06-07T08:09:10Z). | Optional |
| end_time | The RFC 3339 upper bound (exclusive) on event creation date and time (for example, 2025-06-07T09:09:10Z). | Optional |

#### Context Output

There is no context output for this command.

</~XSIAM>

<~PLATFORM>

## License Requirements

The following configuration parameters require the **Cortex XSIAM** license:

- Fetch events

</~PLATFORM>
