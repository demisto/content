To use ServiceNow v2 (Standard Connector), the ServiceNow user needs the `rest_api_explorer` and `web_service_admin` roles, plus read/write access to the tables you work with.

This integration is configured from the ServiceNow connector when the **API Commands, Scripts & Playbooks** sub-capability of **Automation, Remediation & MCP** is enabled. It runs the ticket and record commands. Fetching tickets as issues and mirroring them are in the ServiceNow Fetch Issues (Standard Connector) integration, enabled by the Fetch Issues capability.

The connection uses one of these methods, chosen on the Connection step:
- **OAuth 2.0 Client Credentials Flow**: create an OAuth API endpoint for external clients in ServiceNow (**System OAuth** > **Application Registry**) with the client credentials grant enabled, and enter its Client ID and Client Secret. The platform obtains and renews the access token.
- **OAuth 2.0 JWT Bearer**: create a JWT provider and a JWT verifier map in ServiceNow, and enter the Client ID, Client Secret, RSA private key, Key ID (kid) and User (sub). The integration signs the assertion and exchanges it for an access token.
- **Sign in with ServiceNow**: create an OAuth Inbound Integration in ServiceNow with the authorization code grant and the `mcp_server` scope, enter its Client ID and Client Secret, click **Connect** and sign in. Commands run with the permissions of the user who signed in, and the platform renews the access token.

The `servicenow-oauth-login` command is not available: the connector does not use the OAuth 2.0 password grant.
