## Stairwell

The Stairwell integration needs one API/CLI token from your Stairwell organization. The same token is used for the Stairwell API and the Stairwell reputation API.

### Prerequisites

- A Stairwell account with access to at least one environment.
- Permission to generate an auth token for your organization. If **Auth tokens** is not in your Stairwell settings, ask someone with a higher role to generate one for you.

### Generate the API key

1. Sign in at [app.stairwell.com](https://app.stairwell.com).
2. Open **Settings** from the left menu.
3. Select **Auth tokens** under the **Organization** section.
4. Click **Generate Token** and choose the **API/CLI token** type.
5. Name the token after what will use it (for example `cortex-xsoar`), click **Generate**, and copy the token. It is shown once and cannot be retrieved later.
6. Paste the token into the **API Key** field of the integration instance and click **Test**.

### Optional settings

- **Source Reliability** sets the reliability recorded on every DBotScore the ***file***, ***ip*** and ***domain*** commands return. The default is A - Completely reliable.
- Select **Use system proxy settings** to route requests through the Cortex XSOAR system proxy.
- Select **Trust any certificate (not secure)** to skip TLS certificate verification. This is not recommended for production environments.

### Troubleshooting

- **Test** reports an **Authorization Error** when the token was refused by the Stairwell API or the reputation API. Generate a new token and paste it completely.
- For multi-line YARA rule definitions, use backticks (`` ` ``) instead of quotes to prevent parsing errors in the Cortex XSOAR CLI.

Not a customer? Request access at [stairwell.com/contact](https://stairwell.com/contact/).
