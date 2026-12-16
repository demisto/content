To use ServiceNow v2 (Standard Connector), the ServiceNow user needs the `rest_api_explorer` and `web_service_admin` roles, plus read/write access to the tables you work with.

This integration is configured from the ServiceNow connector when the **Automation and Remediation** capability is enabled. It runs the ticket and record commands. Fetching tickets as issues and mirroring them are in the ServiceNow Fetch Issues (Standard Connector) integration, enabled by the Fetch Issues capability.

The connection uses one of these methods, chosen on the Connection step:
- **OAuth 2.0 Client Credentials Flow**: create an OAuth API endpoint for external clients in ServiceNow (**System OAuth** > **Application Registry**) with the client credentials grant enabled, and enter its Client ID and Client Secret. The platform obtains and renews the access token.
- **OAuth 2.0 JWT Bearer**: create a JWT provider and a JWT verifier map in ServiceNow, and enter the Client ID, Client Secret, RSA private key, Key ID (kid) and User (sub). The integration signs the assertion and exchanges it for an access token.

The `servicenow-oauth-login` command is not available: the connector does not use the OAuth 2.0 password grant.
