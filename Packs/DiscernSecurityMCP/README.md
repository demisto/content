Discern Security gives security teams a single view of their devices, users, applications, vulnerabilities and security-control coverage across their connected security products.

This pack connects Cortex agents to the Discern Security MCP server. Agents can then answer questions such as:

- Which devices are missing an EDR agent?
- Which critical vulnerabilities are on internet-facing hosts?
- Which users don't have MFA enabled?
- Which security products are connected to Discern?

Combined with Cortex's own data, an agent can also check alerts against Discern's view of exposure, for example whether a host with a recent alert is missing security controls.

All Discern tools are read-only.

## What does this pack do?

- Authenticates to Discern with OAuth 2.0 Client Credentials, using a confidential MCP client created in Discern.
- Discovers the Discern MCP tools and creates an agentic action for each one.
- Picks up new Discern tools automatically through hourly tool discovery.
