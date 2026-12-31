## Cisco Webex Teams v2

This integration is configured from the **Cisco Webex** connector and authenticates with OAuth 2.0, using the same Webex integration application as Log Collection. Select **Connect** in the connector to authorize it.

### Prerequisites

Create a client within the required scopes. Save the client ID, client secret, client redirect URI.

Note: The following scopes are required to support all existing commands:

- `spark:people_read`
- `spark-admin:people_write` (admin)
- `spark:rooms_read`
- `spark:rooms_write`
- `spark:memberships_read`
- `spark:memberships_write`
- `spark:messages_read` + `spark:kms`
- `spark:messages_write` + `spark:kms`
- `spark:teams_read`
- `spark:teams_write`
- `spark:team_memberships_read`
- `spark:team_memberships_write`
- `spark:webhooks_read`
- `spark:webhooks_write`
- `spark:organizations_read`
- `spark-admin:licenses_read` (admin)
- `spark-admin:roles_read` (admin)

Enable every scope listed above on the Webex integration application. If one is missing, Webex rejects the authorization with `invalid_scope`. Scopes marked (admin) are granted only when an administrator authorizes.

For more details, see [Authentication](https://developer.webex.com/messaging/docs/authentication) and [Scopes](https://developer.webex.com/messaging/docs/integration-scopes).

The client redirect URI is the callback URL of the Cisco Webex connector. Add it to the **Redirect URI(s)** of your Webex integration application.

The default Server URL, `https://webexapis.com`, works for all commercial Webex organizations. Change it only for Webex for Government or a custom API gateway.
