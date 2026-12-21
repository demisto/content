The SOCRadar MSSP MCP connector connects Cortex agents to a SOCRadar multi-tenant account and manages every company under it: tenant overview, managed companies, provisioning and per-company alarms, assets and findings.

## Prerequisites

- A SOCRadar multi-tenant (MSSP) account.
- The Multi-Tenant ID and Multi-Tenant API key of that account. A company API key is not accepted.
- No client ID or client secret is required. The connector registers itself through OAuth 2.0 Dynamic Client Registration.

## Configure SOCRadar MSSP MCP in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Redirect URL or Authorization Code | The full redirect URL you are sent to after running the \`\!socradar-mssp-mcp-generate-login-url\` command and signing in to SOCRadar. Pasting only the authorization code still works. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### socradar-mssp-mcp-auth-test

***
Tests the authentication configuration with the SOCRadar MSSP MCP server.

#### Base Command

`socradar-mssp-mcp-auth-test`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### socradar-mssp-mcp-generate-login-url

***
Generates the SOCRadar login URL used to authorize this integration instance.

#### Base Command

`socradar-mssp-mcp-generate-login-url`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.
