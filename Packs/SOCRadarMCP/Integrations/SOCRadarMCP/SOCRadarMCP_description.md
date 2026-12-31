## SOCRadar MCP

To obtain the Callback URL, follow these steps:

1. Save the integration instance.
2. Run the integration command `!socradar-mcp-generate-login-url` from the Playground and open the login URL it returns.
3. Sign in with your SOCRadar account, select the company and allow access. "Use API keys instead" is available on the same page.
4. Copy the full URL from your browser's address bar into the **Callback URL** parameter and save the integration instance. The authorization code in the URL expires quickly, so paste it right after signing in.
5. Run the integration command `!socradar-mcp-auth-test` from the Playground to verify that everything is configured correctly.

If the authorization expires or is revoked, repeat steps 2 to 5 to authorize the instance again.
