### Authentication

Choose the **Authentication Method**:

- **API Key** (all regions): generate an API key in the Meraki Dashboard under **My Profile** > **API access**, and enter it in **API Key**.
- **OAuth 2.0** (North America, South America, Europe and Asia-Pacific only, api.meraki.com):
  1. Create an integration at [https://integrate.cisco.com](https://integrate.cisco.com) with the scopes `dashboard:general:config:read`, `dashboard:general:telemetry:read` and `sdwan:telemetry:read`, and add a Redirect URI (for example `https://localhost`).
  2. Enter the **Client ID**, **Client Secret** and **Redirect URI**, then save the instance.
  3. Run `!cisco-meraki-generate-login-url`, sign in, and copy the `code` value from the redirect URL.
  4. Paste it into **Authorization code**, save the instance, and run `!cisco-meraki-auth-test`.
