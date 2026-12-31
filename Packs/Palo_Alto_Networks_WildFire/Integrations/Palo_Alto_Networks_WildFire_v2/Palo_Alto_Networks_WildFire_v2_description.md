#### Authentication
Palo Alto Networks is moving the WildFire API from static API keys to token-based authentication with Strata Cloud Manager (SCM) service accounts. Use **OAuth2 (recommended)** for new instances, and move existing instances from the legacy API key.

##### OAuth2 with a Strata Cloud Manager service account (recommended)
Prerequisites: an SCM tenant with an NGFW or Prisma Access WildFire or Advanced WildFire license. OAuth2 authentication is not available for FedRAMP environments.
1. In Strata Cloud Manager, create a service account in your tenant and copy its **Client ID** and **Client Secret**.
2. In the SCM WildFire settings, create an NGFW or Prisma Access WildFire API key and bind it to the service account. Requests are rejected with *401 Unauthorized* when no API key is bound to the service account.
3. Copy your tenant's **TSG ID**.
4. In the integration configuration, fill in **Client ID**, **Client Secret**, and **TSG ID**. Leave the legacy **API Key** empty.

When the Client ID, Client Secret, and TSG ID are all set, the integration uses them and ignores the legacy API key. The integration generates short-lived access tokens and refreshes them automatically. Allow outbound access to the **Authentication URL** (default: `https://auth.apps.paloaltonetworks.com/am/oauth2/access_token`) from the Cortex tenant or engine.

##### Legacy API key
This API key is used in the *API Key (Legacy)* field in the integration configuration.
1. First, navigate to your [WildFire Account](https://wildfire.paloaltonetworks.com/wildfire/account).
2. Next, log in to your *WildFire* account.
3. Select the *Account* tab from the menu.
4. Lastly, copy the API key.

##### Other Sources of WildFire API keys
- Prisma Cloud Compute
- Prisma Access
- XSOAR TIM

#### WildFire Server URLs
Use the appropriate server URL in the **Server base URL** parameter based on your region or cloud environment:

| Region | Server URL |
| --- | --- |
| Global (default) | https://wildfire.paloaltonetworks.com |
| US Gov Cloud / FedRAMP Moderate | https://pubsec-cloud.wildfire.paloaltonetworks.com |
| US Gov Cloud / FedRAMP High | https://gov-cloud.wildfire.paloaltonetworks.com |
| EU | https://eu.wildfire.paloaltonetworks.com |
| Japan | https://jp.wildfire.paloaltonetworks.com |

For on-premise WildFire appliances, use the appliance IP or hostname with the `/publicapi` path (e.g., `https://192.168.0.1/publicapi`).

Notice: Submitting indicators using the following commands of this integration might make the indicator data publicly available.
- ***wildfire-upload-url***
- ***wildfire-get-url-webartifacts***
See the vendor's documentation for more details.

---
[View Integration Documentation](https://xsoar.pan.dev/docs/reference/integrations/wild-fire-v2)