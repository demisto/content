The Claude connector configures this integration automatically. Do not configure this integration directly. Set it up from the connector page instead.

This integration runs the Claude model commands enabled by **Automation and Remediation > Claude model commands** on the Claude connector. It authenticates with an Anthropic Messages API key. Compliance actions run in the **Anthropic Claude Compliance (Standard Connector)** integration, and Log Collection runs in the **Anthropic Claude Event Collector (Standard Connector)** integration, both in the same pack.

It shares its code with the other Anthropic Claude integrations through the `AnthropicClaudeApiModule`.

## Configure Anthropic Claude Messages (Standard Connector) in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The Anthropic API base URL. Defaults to https://api.anthropic.com/. | True |
| Messages API Key | The Anthropic Messages API key used for the model-assisted commands \(claude-send-message, claude-check-email-\*, and claude-create-soc-email-template\). Generate one at https://platform.claude.com/settings/keys. | False |
| Use system proxy settings | Whether to route requests through the system HTTPS proxy configured on the server. | False |
| Trust any certificate (not secure) | Bypass TLS certificate validation. Not recommended for production use. | False |
| Model | The model that will process the inputs and generate the response. | False |
| Model (Optional - overrides selected choice) | The model that will process the inputs and generate the response. | False |
| Max tokens | The maximum number of tokens that can be generated for the response. Anthropic's API requires this value \(default is 1024\). | False |
| Temperature | The degree of randomness in responses. Lower values \(closer to 0\) produce more deterministic and consistent outputs, while higher values \(up to 1\) increase randomness and variety. | False |
| Top P | The value \(0 to 1\) for nucleus sampling, which considers only the top 'p' percent of probable tokens. Lower values result in more focused outputs, while higher values increase diversity. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### claude-send-message

***
Sends a plain message to the selected Claude model and receives the generated response.

#### Base Command

`claude-send-message`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| message | The message that the Claude model will respond to. | Required |
| reset_conversation_history | Whether to start a new conversation instead of keeping previously sent messages in the conversation context. Possible values are: yes, no. | Optional |
| max_tokens | The maximum number of tokens that can be generated for the response. | Optional |
| temperature | The degree of randomness in responses. Lower values (closer to 0) produce more deterministic and consistent outputs, while higher values (up to 1) increase randomness and variety. | Optional |
| top_p | The value (0 to 1) for nucleus sampling, which considers only the top 'p' percent of probable tokens. Lower values result in more focused outputs, while higher values increase diversity. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| AnthropicClaude.Conversation | Unknown | The entire conversation \(if not reset\) between the user and the Claude model. |

### claude-check-email-header

***
Checks the email header for possible security issues. You can keep asking questions about the provided information by using the claude-send-message command. By default, the command resets the conversation context.

#### Base Command

`claude-check-email-header`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entry_id | The entry ID of an uploaded .eml file. | Required |
| additional_instructions | The additional instructions or security issue to focus on. | Optional |
| max_tokens | The maximum number of tokens that can be generated for the response. | Optional |
| temperature | The degree of randomness in responses. Lower values (closer to 0) produce more deterministic and consistent outputs, while higher values (up to 1) increase randomness and variety. | Optional |
| top_p | The value (0 to 1) for nucleus sampling, which considers only the top 'p' percent of probable tokens. Lower values result in more focused outputs, while higher values increase diversity. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| AnthropicClaude.Conversation | Unknown | The entire conversation \(if not reset\) between the user and the Claude model. |

### claude-check-email-body

***
Checks the email body for possible security issues. You can keep asking questions about the provided information by using the claude-send-message command. By default, the command resets the conversation context.

#### Base Command

`claude-check-email-body`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| entry_id | The entry ID of an uploaded .eml file. | Required |
| additional_instructions | The additional instructions or security issue to focus on. | Optional |
| max_tokens | The maximum number of tokens that can be generated for the response. | Optional |
| temperature | The degree of randomness in responses. Lower values (closer to 0) produce more deterministic and consistent outputs, while higher values (up to 1) increase randomness and variety. | Optional |
| top_p | The value (0 to 1) for nucleus sampling, which considers only the top 'p' percent of probable tokens. Lower values result in more focused outputs, while higher values increase diversity. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| AnthropicClaude.Conversation | Unknown | The entire conversation \(if not reset\) between the user and the Claude model. |

### claude-create-soc-email-template

***
Creates an email template from the conversation context for the SOC to send.

#### Base Command

`claude-create-soc-email-template`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| additional_instructions | The additional instructions or security issue to focus on. | Optional |
| max_tokens | The maximum number of tokens that can be generated for the response. | Optional |
| temperature | The degree of randomness in responses. Lower values (closer to 0) produce more deterministic and consistent outputs, while higher values (up to 1) increase randomness and variety. | Optional |
| top_p | The value (0 to 1) for nucleus sampling, which considers only the top 'p' percent of probable tokens. Lower values result in more focused outputs, while higher values increase diversity. | Optional |

#### Context Output

| **Path** | **Type** | **Description** |
| --- | --- | --- |
| AnthropicClaude.Conversation | Unknown | The entire conversation \(if not reset\) between the user and the Claude model. |
