## Fastly Log Explorer

### Obtain a Fastly API token

To obtain a Fastly API token for the collector:

1. Log in to the Fastly web interface.
2. Go to **Account** → **Personal API tokens** (or **Automation tokens** for a service account).
3. Create a token with at least the Engineer role on the service(s) whose logs will be collected.
4. Copy the token value. It is supplied to the integration as the **API Token** parameter and is sent in the `Fastly-Key` HTTP header on every request.
5. Note the **Service ID** of the Fastly service whose Log Explorer data will be collected (found in the service configuration in the Fastly web interface).

### Required permissions

- **Token permissions (from the Log Explorer API reference):** The endpoint requires an **API token with at least Engineer permissions**. The token must be created by (or assigned to) a user/service account holding at least the Engineer role.
- **User/account access:** The token-creating principal must have access to the target service, and the **Log Explorer & Insights** product must be enabled on the account (Log Explorer only returns data for accounts where it is available).
- **Token type:** Either a **User (personal) API token** or an **Automation token** (service account) works. An Automation token is recommended for an unattended collector because it is not tied to a person's account lifecycle.

See the [Fastly API authentication reference](https://www.fastly.com/documentation/reference/api/auth-tokens/).

### Configuration

- **Server URL** (required): The API base URL. The default is `https://api.fastly.com`. There is a single global endpoint (no regional variants documented).
- **API Token** (required): The Fastly API token.
- **Service ID** (required): The Fastly service ID whose Log Explorer records are collected.
- **Fetch events**: Standard checkbox.
- **Maximum number of events per fetch**: The default is `1000` (100 events per call, 10 calls in total). The page size maximum is 100.
