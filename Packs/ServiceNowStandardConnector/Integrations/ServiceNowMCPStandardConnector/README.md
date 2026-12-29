## ServiceNow MCP (Standard Connector)

This integration is configured automatically as part of the ServiceNow connector.

## Commands

You can execute these commands from the CLI, as part of an automation, or in a playbook.
After you successfully execute a command, a DBot message appears in the War Room with the command details.

### list-tools

***
Retrieves a list of available tools in the ServiceNow MCP server.

#### Base Command

`list-tools`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.

### call-tool

***
Calls a specific tool on the MCP server with optional input parameters.

#### Base Command

`call-tool`

#### Input

| **Argument Name** | **Description** | **Required** |
| --- | --- | --- |
| name | The name of the tool to call. | Required |
| arguments | Parameters for the tool execution. | Optional |

#### Context Output

There is no context output for this command.

### servicenow-mcp-auth-test

***
Test the authentication configuration with the MCP server.

#### Base Command

`servicenow-mcp-auth-test`

#### Input

There are no input arguments for this command.

#### Context Output

There is no context output for this command.
