## Cisco Webex Event Collector v2

This integration is configured from the **Cisco Webex** connector, using a single Webex OAuth 2.0 integration application. Select **Connect** in the connector to authorize it.

### Prerequisites

Create a client within the following scopes:

- `audit:events_read` - Admin Audit Events, Security Audit Events
- `spark-compliance:events_read` - Events
- `spark:kms` - required with the scopes above

Save the client ID, client secret, client redirect URI.

Note:

- To collect Admin Audit Events and Security Audit Events an organization ID parameter is required.
- To fetch Security Audit Events, the Pro Pack must be installed on the Webex instance. Additionally, the Allow user authentication data setting must be enabled: Go to **Management** > **Organization Settings**. In the **User authentication data** section, toggle **Allow user authentication data** ON. For more details, refer to the official Webex documentation.
- Enable every scope listed above on the Webex integration application. If one is missing, Webex rejects the authorization with `invalid_scope`.
- Authorize as a user who is a **Full admin** (required for `audit:events_read`) and has the **Compliance officer** role (required for `spark-compliance:events_read`). Webex silently leaves out any scope the user is not entitled to, and the matching event type then fails with a 403 error.

The client redirect URI is the callback URL of the Cisco Webex connector. Add it to the **Redirect URI(s)** of your Webex integration application.

Events are stored in the `cisco_webex_v2_raw` dataset.
