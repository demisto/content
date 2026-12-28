Connects Cortex agents to SOCRadar Extended Threat Intelligence tools for one company: alarms and incidents, attack surface, dark web and identity intelligence, brand protection and takedown, supply chain, threat actors, vulnerabilities and IoC enrichment.

## Prerequisites

- A SOCRadar platform account with access to the company you want to connect. Sign-in supports 2FA, passkey and SAML SSO.
- Alternatively, SOCRadar API keys for the modules you want to use. Select **Use API keys instead** on the sign-in page.
- No client ID or client secret is required. The connector registers itself through OAuth 2.0 Dynamic Client Registration.

## Configure SOCRadar MCP in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Callback URL | The full URL you are redirected to after running the `!socradar-mcp-generate-login-url` command and signing in to SOCRadar. Cortex uses it to verify the `state` parameter, which protects against CSRF attacks. | False |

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

#### Command example

```!socradar-mcp-auth-test```

#### Human Readable Output

>✅ Authentication successful.

### socradar-mcp-generate-login-url

***
Generates the SOCRadar login URL used to authorize this integration instance.

#### Base Command

`socradar-mcp-generate-login-url`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

#### Command example

```!socradar-mcp-generate-login-url```

#### Human Readable Output

>### Authorization instructions
>
>1. Click on the login URL to sign in and grant Cortex permissions for your MCP server.
> You will be automatically redirected to a link with the following structure:
> ```REDIRECT_URI?code=AUTH_CODE&state=STATE```
>2. Copy the **entire URL** from your browser's address bar and paste it in the instance configuration under the **Redirect URL or Authorization Code** parameter.
> Pasting the full URL lets Cortex verify the `state` parameter, which protects against CSRF attacks.
> Pasting only the `AUTH_CODE` still works, but this verification is skipped, and support for it is deprecated and will be removed in a future version.
>3. Save the instance configuration.
> **IMPORTANT NOTE**: Authentication code is time-sensitive and expires quickly.
> Please copy the redirect URL to the instance configuration within a short time frame after generating the login URL.
>
>4. To check connectivity, run the **!socradar-mcp-auth-test** command.
