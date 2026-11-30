# ServiceNow (Standard Connector)

Satellite pack of ServiceNow used by the ServiceNow connector. Shares its logic with the ServiceNow
and ServiceNow MCP packs via the ServiceNowv2ApiModule, ServiceNowEventCollectorApiModule,
ServiceNowCMDBApiModule, ServiceNowIAMApiModule and ServiceNowMCPApiModule. Configure it from the
connector page, not directly.

The layouts, classifiers, mappers, incident fields and playbooks of the ServiceNow pack are used as
they are, so this pack depends on it.

## Authentication

The connector's Connection step offers these methods for the ServiceNow integrations:

| Method | Used by | Notes |
|---|---|---|
| Username and Password | ServiceNow v2, Event Collector, CMDB, IAM | Basic authentication. |
| OAuth 2.0 Client Credentials (Marketplace) | ServiceNow v2, Event Collector, CMDB | The platform obtains and renews the access token. Separate from the OAuth 2.0 Client Credentials connection used by CMDB Data Collection. |
| OAuth 2.0 JWT Bearer | ServiceNow v2, CMDB | Client ID, Client Secret, RSA private key, Key ID (kid), User (sub) and optional Issuer (iss). The integration signs the assertion and exchanges it at `/oauth_token.do`. |
| Sign in with ServiceNow (OAuth 2.0 Authorization Code) | ServiceNow MCP | The platform runs the sign-in and renews the access token. |

The OAuth 2.0 password grant (`Use OAuth Login` and the `*-oauth-login` commands) is not offered by
the connector. Use the Client Credentials or JWT Bearer method instead.

## Moving from the legacy ServiceNow integrations

1. Create the ServiceNow connector instance with the capabilities you need.
2. For Log Collection, set the event types and limits to the values of the legacy ServiceNow Event
   Collector instance, then disable the legacy instance. Both write to the `servicenow_servicenow_raw`
   dataset, so running them together creates duplicate events.
3. For Fetch Issues, disable fetching on the legacy ServiceNow v2 instance before enabling it on the
   connector, and set **First fetch timestamp** to the time of the last legacy fetch.
4. Validate: run `!servicenow-query-tickets`, `!servicenow-cmdb-records-list`, `!iam-get-user` and
   `!service-now-get-audit-logs should_push_events=false`, and check that mirroring works on an open
   issue.
