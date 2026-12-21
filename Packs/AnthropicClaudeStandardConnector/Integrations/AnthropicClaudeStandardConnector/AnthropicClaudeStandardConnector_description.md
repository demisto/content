## Anthropic Claude Compliance Standard Connector

The **Claude** connector configures this integration automatically. Do not configure this integration directly. Set it up from the connector page instead.

- This integration runs the **Compliance actions** (under **Automation and Remediation**). They use the Anthropic Compliance Access Key (`sk-ant-api01-...`). The delete commands also require the `delete:compliance_user_data` scope.
- The Claude model commands run in the **Anthropic Claude Messages (Standard Connector)** integration, which uses an Anthropic Messages API key.
- **Log Collection** runs in the **Anthropic Claude Event Collector (Standard Connector)** integration.
