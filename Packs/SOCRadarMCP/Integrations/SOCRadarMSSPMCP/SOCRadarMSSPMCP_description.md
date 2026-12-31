## SOCRadar MSSP MCP

To obtain the Callback URL, follow these steps:

1. Save the integration instance.
2. Run the integration command `!socradar-mssp-mcp-generate-login-url` from the Playground and open the login URL it returns.
3. Enter your Multi-Tenant ID and Multi-Tenant API key, then select Verify and connect. A company API key is not accepted.
4. Copy the full URL from your browser's address bar into the **Callback URL** parameter and save the integration instance. The authorization code in the URL expires quickly, so paste it right after signing in.
5. Run the integration command `!socradar-mssp-mcp-auth-test` from the Playground to verify that everything is configured correctly.

If the authorization expires or is revoked, repeat steps 2 to 5 to authorize the instance again.
