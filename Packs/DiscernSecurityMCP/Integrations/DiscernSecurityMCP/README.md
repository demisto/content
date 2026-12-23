Connect Cortex agents to the Discern Security MCP server and use its read-only tools to query devices, users, applications, vulnerabilities and security-control coverage.

The integration discovers the tools on the Discern MCP server and creates an agentic action of type **MCP Tool** for each one. Tool discovery runs when the instance is saved and every hour after that, so new Discern tools appear without an update to this pack.

## Prerequisites

In the Discern console, register a confidential client:

1. Sign in as the Discern account the tools should run as. The client acts as the person who creates it, so we recommend a dedicated account. The account needs an administrator role and access to Discern AI.
2. Go to **Account > MCP Setup** and click **Add new client**. Enter a name, for example *Cortex*, and click **Continue**.
3. Select **Confidential client**, choose when the secret expires (90 days by default, up to 365 days) and click **Create client and secret**.
4. Copy the client ID and client secret. The secret is shown only once and can't be renewed: before it expires, register a new client and update the instance.

The integration authenticates with OAuth 2.0 Client Credentials and requests the `discern_mcp.read` scope. Each access token lasts one hour, and the integration requests a new one when it expires.

For more detail, see the [Discern MCP Client Configuration Guide](https://docs.discernsecurity.com/mcp/DiscernSecurity_MCP.pdf).

## Configure Discern Security MCP in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Server URL | The Discern MCP server URL. Default: `https://mcp.discernsecurity.com/mcp`. Change it only if Discern support asks you to. | False |
| Client ID | The client ID of a Discern confidential client. | True |
| Client Secret | The client secret of that confidential client. | True |
| Token Endpoint | The Discern OAuth 2.0 token endpoint. Default: `https://api.discernsecurity.com/accounts/auth/mcp/token`. Change it only if Discern support asks you to. | False |

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### discern-security-mcp-auth-test

***
Tests the authentication configuration with the Discern Security MCP server.

#### Base Command

`discern-security-mcp-auth-test`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

#### Command example

```!discern-security-mcp-auth-test```

#### Human Readable Output

>✅ Authentication successful.

## Using the Discern tools in an agent

1. After you save the instance, open **Agentic Assistant Hub > Actions** and search for **Discern**.
2. Cortex marks new MCP actions as **Sensitive**, so each call waits for approval. All Discern tools are read-only, so you can clear the flag on them.
3. Add the Discern actions to a custom agent.

Don't rename the integration instance after saving it. The actions are tied to the instance name and stop working after a rename.
