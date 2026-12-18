## Dataminr CTTI

To use the integration, an API key is required. It is created by a CTTI admin under **Server Configuration > API Keys > Create key** and belongs to that user, so the instance sees that user's saved searches. Each saved search to fetch must have **Public API alerts stream** enabled on the same screen.

Each fetched alert becomes a **Dataminr CTTI Alert** issue, with no correlation rule to create. Keep the **Enrich Issue - Dataminr CTTI** trigger enabled on **Automation Rules**: it attaches the enrichment playbook to each new issue. Pick the CTTI levels that become issues in **Alert Severities** (High, Critical and Urgent by default). For optional rules that match alerts against your own organizations, endpoints and network events, run `!DataminrCTTICorrelationRules`.

Use a separate CTTI API key for each instance: CTTI allows about one request per second per key, and the fetch and the enrichment playbook share the instance's key.

### Instance Configuration

1. Configure an integration instance with a valid Server URL (ending in `/api`) and API Key.
2. Click **Test** to validate the connection.
3. To fetch Dataminr CTTI alerts, select the option **Fetch alerts** and follow the table to update configuration parameters.

| **Parameter** | **Value** |
| --- | --- |
| Classifier | N/A |
| Alert type | Dataminr CTTI Alert |
| Mapper (incoming) | Dataminr CTTI - Incoming Mapper |

API keys expire (they are JWTs with no refresh). When CTTI rejects the key, fetching stops and the instance health shows the error until a new key is entered.

#### Support

- If you have questions or concerns about the content you’re receiving, please reach out for support at [https://www.dataminr.com/dataminr-support#support](https://www.dataminr.com/dataminr-support#support), OR email your Dataminr Customer Success Manager.
