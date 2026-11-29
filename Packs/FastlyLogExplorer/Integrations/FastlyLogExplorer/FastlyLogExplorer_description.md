## Fastly Log Explorer

To obtain a Fastly API token for the collector:

1. Log in to the Fastly web interface.
2. Go to **Account** → **Personal API tokens** (or **Automation tokens** for a service account).
3. Create a token with the required role on the service(s) whose logs will be collected (see **Required permissions** below).
4. Copy the token value — it is supplied to the integration (see Authentication).
5. Note the **Service ID** of the Fastly service whose Log Explorer data will be collected (found in the service configuration in the Fastly web interface).

### Required permissions

- **Token permissions (from the Log Explorer API reference):** the endpoint requires an **API token with at least Engineer permissions**. The token must be created by (or assigned to) a user/service account holding at least the Engineer role.
- **User/account access:** the token-creating principal must have access to the target service, and the **Log Explorer & Insights** product must be enabled on the account (Log Explorer only returns data for accounts where it is available).
- **Token type:** either a **User (personal) API token** or an **Automation token** (service account) works; an Automation token is recommended for an unattended collector because it is not tied to a person's account lifecycle.

See the Fastly API authentication reference: [https://www.fastly.com/documentation/reference/api/auth-tokens/](https://www.fastly.com/documentation/reference/api/auth-tokens/)
