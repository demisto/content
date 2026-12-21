The SOCRadar MCP connector connects Cortex agents to SOCRadar Extended Threat Intelligence tools for one company: alarms and incidents, attack surface, dark web and identity intelligence, brand protection and takedown, supply chain, threat actors, vulnerabilities and IoC enrichment.

## Prerequisites

- A SOCRadar platform account with access to the company you want to connect. Sign-in supports 2FA, passkey and SAML SSO.
- Alternatively, SOCRadar API keys for the modules you want to use. Select **Use API keys instead** on the sign-in page.
- No client ID or client secret is required. The connector registers itself through OAuth 2.0 Dynamic Client Registration.

## Configure SOCRadar MCP in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Redirect URL or Authorization Code | The full redirect URL you are sent to after running the \`\!socradar-mcp-generate-login-url\` command and signing in to SOCRadar. Pasting only the authorization code still works. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### socradar-mcp-auth-test

***
Tests the authentication configuration with the SOCRadar MCP server.

#### Base Command

`socradar-mcp-auth-test`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### socradar-mcp-generate-login-url

***
Generates the SOCRadar login URL used to authorize this integration instance.

#### Base Command

`socradar-mcp-generate-login-url`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.
