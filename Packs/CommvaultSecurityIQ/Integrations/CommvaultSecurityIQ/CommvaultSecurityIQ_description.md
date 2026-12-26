Commvault Cloud provides pre-built integrations, automation workflows, and playbooks to streamline operations, enhance threat intelligence integration, and gain actionable insights through advanced reporting and analytics.
This integration was integrated and tested with version 6.9.0 of CommvaultSecurityIQ.

## Configure Commvault Cloud on Cortex XSOAR

1. Navigate to **Settings** > **Integrations** > **Servers & Services**.
2. Search for Commvault Cloud.
3. Click **Add instance** to create and configure a new integration instance.

   | **Parameter**| **Required**|
   | ---| ---|
   | Enable inbound forwarding| False|
   | Mapper (incoming)| True|
   | Commvault Webservice Url| True|
   | Commvault Access Token| True|
   | Commvault Refresh Token| True|
   | Port mapping (&lt;port&gt; or &lt;host port&gt;:&lt;docker port&gt;)| False|
   | Incident type| False|
   | Fetch incidents| False|
   | Incidents Fetch Interval| False|
   | Forwarding Rule| False|
   | First fetch timestamp (&lt;number&gt; &lt;time unit&gt;, e.g., 12 hours, 7 days)| False|
   | Webhook Listener Username| False|

4. Click **Test** to validate the URLs, token, and connection.

### Access token renewal

The integration renews the access token automatically with the refresh token, so you only enter both tokens once when you configure the instance.

- Each renewal replaces the previous tokens. The configured tokens stop working after the first renewal, and the new ones are stored by the integration.
- Do not run the same instance from two places at the same time, since a second renewal would fail with an outdated refresh token.
- To use different tokens, update both the access token and the refresh token in the instance configuration.
- Renew the tokens before the refresh token expires.

**Note:** Enable "Fetch incidents" for polling the `/Client/Anomaly` API.

**Note:** Enable "Inbound forwarding" only for Syslog or Webhook collection. Do not enable it with "Fetch incidents".

**Note:** Set Mapper (incoming) to "Commvault Suspicious File Activity Mapper"
