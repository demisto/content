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

## Tools

Tool availability depends on the permissions granted to the user and server configuration.
The list below reflects the tools available at the time this pack was created and may change.

`Atlassian_MCP_addCommentToJiraIssue` `Atlassian_MCP_addWorklogToJiraIssue` `Atlassian_MCP_atlassianUserInfo` `Atlassian_MCP_createConfluenceFooterComment` `Atlassian_MCP_createConfluenceInlineComment` `Atlassian_MCP_createConfluencePage` `Atlassian_MCP_createIssueLink` `Atlassian_MCP_createJiraIssue` `Atlassian_MCP_editJiraIssue` `Atlassian_MCP_fetch` `Atlassian_MCP_getAccessibleAtlassianResources` `Atlassian_MCP_getConfluenceCommentChildren` `Atlassian_MCP_getConfluencePage` `Atlassian_MCP_getConfluencePageDescendants` `Atlassian_MCP_getConfluencePageFooterComments` `Atlassian_MCP_getConfluencePageInlineComments` `Atlassian_MCP_getConfluenceSpaces` `Atlassian_MCP_getContentFormatGuide` `Atlassian_MCP_getIssueLinkTypes` `Atlassian_MCP_getJiraIssue` `Atlassian_MCP_getJiraIssueRemoteIssueLinks` `Atlassian_MCP_getJiraIssueTypeMetaWithFields` `Atlassian_MCP_getJiraProjectIssueTypesMetadata` `Atlassian_MCP_getPagesInConfluenceSpace` `Atlassian_MCP_getTransitionsForJiraIssue` `Atlassian_MCP_getVisibleJiraProjects` `Atlassian_MCP_lookupJiraAccountId` `Atlassian_MCP_searchConfluenceUsingCql` `Atlassian_MCP_searchJiraIssuesUsingJql` `Atlassian_MCP_transitionJiraIssue` `Atlassian_MCP_updateConfluencePage` `chat` `create_artifact_comment` `create_image` `delete_artifact_comment` `edit_image` `employee_search` `get_artifact_version` `list_artifact_versions` `memory` `memory_schema` `read_artifact_comments` `read_document` `reply_to_artifact_comment` `search` `set_artifact_comment_reaction` `set_artifact_comment_status` `share_artifact` `update_artifact` `upload_artifact` `user_activity`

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
