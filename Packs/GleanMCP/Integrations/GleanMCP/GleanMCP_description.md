## Glean MCP

Enter your Glean **Instance ID**, the name of your Glean instance. For example, if your Glean backend host is `example-be.glean.com`, your Instance ID is `example`.

Select one of the following authentication types.

### OAuth 2.0 Dynamic Client Registration (recommended)

1. Set **Authentication Type** to **OAuth 2.0 Dynamic Client Registration** and save the integration instance.
2. Run the integration command `!glean-mcp-generate-login-url` from the Playground and open the link it returns.
3. Sign in to Glean. After you sign in, the browser shows "This site can't be reached" on `127.0.0.1`. This is expected.
4. Copy the full URL from the browser's address bar into the **Redirect URL or Authorization Code** parameter and save the integration instance.
5. Run the integration command `!glean-mcp-auth-test` from the Playground to verify the configuration.

### Bearer

1. Ask your Glean administrator for a user-scoped Glean API token with MCP access.
2. Set **Authentication Type** to **Bearer** and paste the token into the **API Token** parameter.
3. Save the integration instance and click **Test**.
