## ServiceNow Fetch Issues (Standard Connector)

This integration fetches ServiceNow tickets as issues and mirrors them. It is configured from the ServiceNow connector when the **Fetch Issues** capability is enabled, independently of Automation, Remediation & MCP.

The ServiceNow user needs the `rest_api_explorer` and `web_service_admin` roles, plus read access to the ticket tables you fetch (and write access for outgoing mirroring).

The connection uses one of these methods, chosen on the Connection step:
- **OAuth 2.0 Client Credentials Flow**: create an OAuth API endpoint for external clients in ServiceNow (**System OAuth** > **Application Registry**) with the client credentials grant enabled, and enter its Client ID and Client Secret. The platform obtains and renews the access token.
- **OAuth 2.0 JWT Bearer**: create a JWT provider and a JWT verifier map in ServiceNow, and enter the Client ID, Client Secret, RSA private key, Key ID (kid) and User (sub). The integration signs the assertion and exchanges it for an access token.
- **Sign in with ServiceNow**: create an OAuth Inbound Integration in ServiceNow with the authorization code grant and the `mcp_server` scope, enter its Client ID and Client Secret, click **Connect** and sign in. Commands run with the permissions of the user who signed in, and the platform renews the access token.

The ticket commands (`servicenow-get-ticket`, `servicenow-create-ticket` and so on) are in the ServiceNow v2 (Standard Connector) integration, enabled by the **API Commands, Scripts & Playbooks** sub-capability of Automation, Remediation & MCP.
