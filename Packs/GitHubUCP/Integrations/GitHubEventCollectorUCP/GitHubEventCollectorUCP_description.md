## GitHub Event Collector

Collects GitHub audit logs, and code scanning, secret scanning and Dependabot alerts for an organization.

### Server URL

Specify the organization URL; replace the `${ORGANIZATION}` value with your organization: `https://api.github.com/orgs/${ORGANIZATION}`. The integration adds the endpoint of each event type (for example `/audit-log`) itself.

**Collect the enterprise audit log.** Set **Server URL** to `https://api.github.com/enterprises/<enterprise>`. This returns the enterprise audit log in one stream, including `business.*` events. The enterprise audit log supports the **Audit logs** event type only. To also collect alerts, configure a second instance with an organization Server URL and set its **Event types** to the alert types only (clear **Audit logs**), so audit events are not collected twice.

### Event types

Select the event types to collect: **Audit logs** (default), **Code scanning alerts**, **Secret scanning alerts** and **Dependabot alerts**. The alert types require an organization Server URL. The first fetch of an alert type collects only alerts created or updated after the type is enabled. Before that, the ***github-get-events*** command shows the first page of alerts (most recently updated first, up to the limit) without saving any fetch state. **The event types to include** parameter (`all` / `web` / `git`) filters audit logs only.

### Show actor IP addresses in the audit log

GitHub adds the actor IP address to audit-log events only after IP disclosure is turned on.

- Organization: go to the organization **Settings** > **Archive: Logs** > **Audit log**, open the **Settings** tab, and under "Disclose actor IP addresses in audit logs" select **Enable source IP disclosure**, then **Save**. Organization owners only. GitHub labels this setting public preview.
- Enterprise: go to the enterprise **Settings** > **Audit log**, open the **Settings** tab and select the same option. Enterprise owners only. The setting also shows IP addresses in the audit log of every organization in the enterprise.

### Keep the collector running

GitHub keeps Git events for 7 days. Git events from a gap longer than 7 days cannot be collected later.

### API Token

1. [Verify your email address](https://docs.github.com/en/enterprise-cloud@latest/account-and-profile/how-tos/email-preferences/verifying-your-email-address), if it has not been verified yet.
2. In GitHub, click your profile picture, then click **Settings**.
3. In the left sidebar, click **Developer settings**.
4. In the left sidebar, under **Personal access tokens**, click **Tokens (classic)**.
5. Select **Generate new token**, then click **Generate new token (classic)**.
6. In the **Note** field, give the token a descriptive name.
7. Select a suitable **Expiration** date by choosing the default option or click **Custom** to enter a specific date.
8. Select the **Scopes** to grant this token, per the event types you select (see **Permissions**).
9. Click **Generate token**.
10. Save the token in a secure location and use it to configure an instance of this integration.
11. Test the configuration and save the instance.

For more information, refer to the documentation on [creating a GitHub personal access token (classic)](https://docs.github.com/en/enterprise-cloud@latest/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens#creating-a-personal-access-token-classic).

### Permissions

Grant the token access for each event type you select. A token used for several event types needs the access of every row.

| Event type | User role | Classic token scope | Fine-grained token permission |
| --- | --- | --- | --- |
| Audit logs (organization URL) | Organization owner | `read:audit_log` | Organization **Administration**: Read |
| Audit logs (enterprise URL) | Enterprise admin | `read:audit_log` | Not supported; GitHub App tokens are not accepted either (use a classic token) |
| Code scanning alerts | Organization owner or security manager | `security_events` or `repo` (`public_repo` when all repositories are public) | Repository **Code scanning alerts**: Read |
| Secret scanning alerts | Organization administrator or security manager | `security_events` or `repo` (`public_repo` when all repositories are public) | Repository **Secret scanning alerts**: Read |
| Dependabot alerts | Organization owner or security manager | `security_events` or `repo` (`public_repo` when all repositories are public) | Repository **Dependabot alerts**: Read |
