To connect to Glean with OAuth 2.0 Dynamic Client Registration (recommended), follow these steps:

1. Set **Authentication Type** to **OAuth 2.0 Dynamic Client Registration**, then save the integration instance.
2. Run the integration command `!glean-mcp-generate-login-url` from the Playground and open the link it returns.
3. Sign in to Glean. After you sign in, the browser shows "This site can't be reached" on `127.0.0.1`. This is expected.
4. Copy the full URL from the browser's address bar into the **Redirect URL or Authorization Code** parameter and save the integration instance.
5. Run the integration command `!glean-mcp-auth-test` from the Playground to verify the configuration.

The access token is refreshed automatically. It lasts 7 days, and the refresh token lasts 180 days.

To connect with Bearer authentication instead, set **Authentication Type** to **Bearer**, paste a user-scoped Glean API token into the **API Token** parameter, and run `!glean-mcp-auth-test`.
