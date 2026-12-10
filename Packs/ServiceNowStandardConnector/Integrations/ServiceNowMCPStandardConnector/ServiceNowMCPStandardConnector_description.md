ServiceNow MCP (Standard Connector) connects to a ServiceNow Model Context Protocol (MCP) server.

This integration is configured from the ServiceNow connector. On the Connection step, choose **Sign in with ServiceNow**: create an OAuth API endpoint for external clients in ServiceNow with the `mcp_server` scope, register the platform callback URL as its redirect URL, and enter its Client ID and Client Secret. The platform runs the sign-in and renews the access token, so the `servicenow-mcp-generate-login-url` command and the authorization code are not needed.
