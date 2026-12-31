## Fastly Log Explorer

### Authentication

The integration authenticates with a Fastly API token. The token is sent in the `Fastly-Key` HTTP header on every request. No token-exchange or OAuth flow is used.

### Permissions

- The endpoint requires an API token with at least Engineer permissions. The token must be created by (or assigned to) a user or service account holding at least the Engineer role.
- The principal that creates the token must have access to the target service, and the **Log Explorer & Insights** product must be enabled on the account. Log Explorer only returns data for accounts where it is available.
- Either a **User (personal) API token** or an **Automation token** (service account) works. An Automation token is recommended for an unattended collector because it is not tied to a person's account lifecycle.

For more details, see the [Fastly API authentication reference](https://www.fastly.com/documentation/reference/api/auth-tokens/).

### Get an API token and the Service ID

To obtain a Fastly API token for the collector:

1. Log in to the Fastly web interface.
2. Go to **Account** → **Personal API tokens** (or **Automation tokens** for a service account).
3. Create a token with the required role on the service(s) whose logs will be collected (see Permissions).
4. Copy the token value. You enter it in the **API Token** parameter.
5. Note the **Service ID** of the Fastly service whose Log Explorer data will be collected. You find it in the service configuration in the Fastly web interface. You enter it in the **Service ID** parameter.

### Configuration

- **Server URL**: The API base URL. The default is `https://api.fastly.com`, a single global endpoint with no regional variants.
- **API Token**: The Fastly API token.
- **Service ID**: The Fastly service ID whose Log Explorer records are collected.
- **Fetch events**: Select this checkbox to collect events.
- **The maximum number of events per fetch**: The default is 1000.
