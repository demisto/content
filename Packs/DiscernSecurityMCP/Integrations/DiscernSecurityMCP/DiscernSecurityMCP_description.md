## Discern Security MCP

Connects Cortex agents to the Discern Security MCP server. The integration discovers Discern's tools and creates an agentic action for each one. All Discern tools are read-only.

### Before you start

In the Discern console, register a **confidential client**:

1. Sign in as the Discern account the tools should run as. The client acts as the person who creates it, so we recommend a dedicated account. The account needs an administrator role and access to Discern AI.
2. Go to **Account > MCP Setup** and click **Add new client**. Enter a name, for example *Cortex XSIAM*, and click **Continue**.
3. Select **Confidential client**, choose when the secret expires (90 days by default, up to 365 days) and click **Create client and secret**.
4. Copy the **Client ID** and **Client Secret**. The secret is shown only once.

See the [Discern MCP Client Configuration Guide](https://docs.discernsecurity.com/mcp/DiscernSecurity_MCP.pdf) for details.

### Configuration

- **Client ID** / **Client Secret**: the values from the Discern confidential client.
- **Server URL** and **Token Endpoint** (advanced): leave the defaults unless Discern support asks you to change them.

Click **Test** to check the connection, or run `!discern-security-mcp-auth-test`.

### After you save the instance

- The Discern tools appear in **Agentic Assistant Hub > Actions** as **MCP Tool** actions. Add them to a custom agent.
- Cortex marks new MCP actions as **Sensitive**, so each call waits for approval. All Discern tools are read-only, so you can clear the flag on them.
- Don't rename the integration instance after saving it. The actions are tied to the instance name and stop working after a rename.
- Client secrets expire and can't be renewed. Before the secret expires, register a new confidential client in Discern, update the instance with its Client ID and Client Secret, then delete the old client.
- The client stops working if the Discern account that created it is deactivated.
