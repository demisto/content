## ServiceNow MCP (Standard Connector)

This integration connects securely with a ServiceNow Model Context Protocol (MCP) server, allowing you to access its tools in real time. It is configured from the ServiceNow connector, not from this page.

## Prerequisites

1. In your ServiceNow instance, navigate to **All > MCP Server Console** and ensure an MCP server is configured (or use the preconfigured **Quickstart Server**).
2. Create an **OAuth Inbound Integration** in **Machine Identity Console** with the **OAuth - Authorization code grant** type.
   - Set the **Redirect URL** to the platform callback URL for your region: `https://agent-gateway-public-api-<region>.traps.paloaltonetworks.com/logs/ucp/oauth2/callback` (for example, `prod-us` for the US region). The sign-in fails with a redirect URI mismatch if the value does not match exactly.
   - Set the **Token Format** to **JWT**.
   - Set the token to **Broadly Scoped** by disabling **Allow access only to APIs in selected scope**.
     - See [ServiceNow docs](https://www.servicenow.com/docs/r/intelligent-experiences/enable-ai-experiences/connect-mcp-server-client.html?section=create-oauth-inbound-integration-mcp-client) regarding this requirement.
   - Save the integration and note the **Client ID** and **Client Secret**.

## Configuration

1. In the ServiceNow connector, enter your **ServiceNow Instance URL** (e.g., `dev12345.service-now.com`).
2. Select the **Automation, Remediation & MCP** capability and its **Model Context Protocol (MCP)** sub-capability.
3. On the **Connection** step, choose **Sign in with ServiceNow**, enter the **Client ID** and **Client Secret** from the OAuth Inbound Integration, click **Connect** and sign in with a ServiceNow user.
4. In the **Model Context Protocol (MCP)** configuration, enter the **MCP Server Name** (use `sn_mcp_server_default` for the Quickstart Server).
5. Save the connector, then run `!servicenow-mcp-auth-test` from the Playground to verify connectivity.

The platform runs the sign-in and renews the access token, so the `servicenow-mcp-generate-login-url` command and the **Redirect URL or Authorization Code** parameter are not needed.
