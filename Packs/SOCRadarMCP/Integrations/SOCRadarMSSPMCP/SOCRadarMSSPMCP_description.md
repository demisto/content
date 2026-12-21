## SOCRadar MSSP MCP

To obtain the Redirect URL or Authorization Code, follow these steps:

1. Save the integration instance.
2. Run the integration command `!socradar-mssp-mcp-generate-login-url` from the Playground and open the login URL it returns.
3. Enter your Multi-Tenant ID and Multi-Tenant API key, then select Verify and connect. A company API key is not accepted.
4. Copy the authorization code shown on the redirect page (or the full redirect URL) into the **Redirect URL or Authorization Code** parameter and save the integration instance. The code expires quickly, so paste it right after signing in.
5. Run the integration command `!socradar-mssp-mcp-auth-test` from the Playground to verify that everything is configured correctly.

If the authorization expires or is revoked, repeat steps 2 to 5 to authorize the instance again.
