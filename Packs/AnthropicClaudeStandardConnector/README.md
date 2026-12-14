
# Anthropic Claude (Standard Connector)

## What does this pack do?

This pack contains the integrations behind the Cortex XSOAR handlers of the Claude connector.

- **Anthropic Claude Compliance (Standard Connector)** provides:
  - **Automation and Remediation > Compliance actions**: the directory, chat and project read commands, and the irreversible chat file and project document delete commands. These use the Compliance Access Key.
- **Anthropic Claude Messages (Standard Connector)** provides:
  - **Automation and Remediation > Claude model commands**: send a message, check email headers and bodies, and create SOC email templates. These use the Messages API key.
- **Anthropic Claude Event Collector (Standard Connector)** provides:
  - **Log Collection**: the Compliance API Activity Feed, collected into the *anthropic_claude_raw* dataset. This uses the Compliance Access Key.

All three integrations share their code with the Anthropic Claude pack through the `AnthropicClaudeApiModule`.

This pack is configured automatically as part of the Claude connector. Do **not** configure the integrations directly. Set them up from the connector page instead.
