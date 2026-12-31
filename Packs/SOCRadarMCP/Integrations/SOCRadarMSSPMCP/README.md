Connects Cortex agents to a SOCRadar multi-tenant account and manages every company under it: tenant overview, managed companies, provisioning and per-company alarms, assets and findings.

## Prerequisites

- A SOCRadar multi-tenant (MSSP) account.
- The Multi-Tenant ID and Multi-Tenant API key of that account. A company API key is not accepted.
- No client ID or client secret is required. The connector registers itself through OAuth 2.0 Dynamic Client Registration.

## Configure SOCRadar MSSP MCP in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Callback URL | The full URL you are redirected to after running the `!socradar-mssp-mcp-generate-login-url` command and signing in to SOCRadar. Cortex uses it to verify the `state` and `iss` parameters, which protect against CSRF and authorization server mix-up attacks. | False |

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

#### Command example

```!socradar-mssp-mcp-auth-test```

#### Human Readable Output

>✅ Authentication successful.

### socradar-mssp-mcp-generate-login-url

***
Generates the SOCRadar login URL used to authorize this integration instance.

#### Base Command

`socradar-mssp-mcp-generate-login-url`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

#### Command example

```!socradar-mssp-mcp-generate-login-url```

#### Human Readable Output

>### Authorization instructions
>
>1. Click on the login URL to sign in and grant Cortex permissions for your MCP server.
> You will be automatically redirected to a link with the following structure:
> ```REDIRECT_URI?code=AUTH_CODE&state=STATE&iss=ISSUER```
>2. Copy the **entire URL** from your browser's address bar and paste it in the instance configuration under the **Redirect URL or Authorization Code** parameter.
> Pasting the full URL lets Cortex verify the `state` and `iss` parameters, which protect against CSRF and authorization-server mix-up attacks.
> Pasting only the `AUTH_CODE` still works, but these verifications are skipped, and support for it is deprecated and will be removed in a future version.
>3. Save the instance configuration.
> **IMPORTANT NOTE**: Authentication code is time-sensitive and expires quickly.
> Please copy the redirect URL to the instance configuration within a short time frame after generating the login URL.
>
>4. To check connectivity, run the **!socradar-mssp-mcp-auth-test** command.
