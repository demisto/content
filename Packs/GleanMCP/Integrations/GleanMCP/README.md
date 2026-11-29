Use this integration to connect Cortex to a Glean instance through its built-in Model Context Protocol (MCP) server and use Glean search and document tools.

## Configure Glean MCP in Cortex

| **Parameter** | **Description** | **Required** |
| --- | --- | --- |
| Glean instance URL | The Glean backend URL for your instance, for example `https://acme-be.glean.com`. Do not use the `app.glean.com` web address. | True |
| Server name | The name of the Glean MCP server. Default: `default`. | False |
| Authentication Type | `OAuth 2.0 Dynamic Client Registration` (default) or `Bearer`. | True |
| Redirect URL or Authorization Code | Required for OAuth. Paste the full redirect URL after you run `!glean-mcp-generate-login-url` and sign in. | False |
| API Token | Required for Bearer. A user-scoped Glean API token with MCP access. | False |
| Trust any certificate (not secure) | Select to trust any certificate. Not recommended for production. | False |

## Known limitations

- The `chat` tool may fail. The MCP module waits 5 seconds for a response, and Glean's chat takes longer. The `search` and `read_document` tools respond in 2 to 7 seconds.
- `employee_search` returns no results on the Glean partner sandbox, which has no people data.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### glean-mcp-auth-test

***
Test the authentication configuration with the Glean MCP server.

#### Base Command

`glean-mcp-auth-test`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### glean-mcp-generate-login-url

***
Generate an authentication login URL.

#### Base Command

`glean-mcp-generate-login-url`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### list-tools

***
Retrieves a list of available tools in the Glean MCP server. This command is hidden in the UI.

#### Base Command

`list-tools`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### call-tool

***
Calls a specific tool on the Glean MCP server with optional input parameters. This command is hidden in the UI.

#### Base Command

`call-tool`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| name | The name of the tool to call. | Required |
| arguments | Parameters for the tool execution, as a JSON object. | Optional |

#### Context Output

There is no context output for this command.
