## Dataminr CTTI Event Collector

To use the integration, an API key is required. It is created by a CTTI admin under **Server Configuration > API Keys > Create key** and belongs to that user, so the instance sees that user's saved searches. Each saved search to collect must have **Public API alerts stream** enabled on the same screen.

The integration writes CTTI alerts to the `dataminr_ctti_raw` dataset. It does not create issues; correlation rules that you create do (see the pack README for examples).

### Instance Configuration

1. Configure an integration instance with a valid Server URL (ending in `/api`) and API Key.
2. Click **Test** to validate the connection.
3. To collect Dataminr CTTI alerts, select the option **Fetch Events** and follow the table to update configuration parameters.

| **Parameter** | **Description** |
| --- | --- |
| Server URL | The CTTI API URL for your tenant, ending in /api (for example https://demo.ctti.us.dataminr.com/api). |
| API Key | The CTTI API key, created in CTTI under Server Configuration -> API Keys. |
| Use system proxy settings | Indicates whether to use the system proxy settings to connect to the API. |
| Trust any certificate (not secure) | Indicates whether to allow connections without verifying SSL certificate's validity. |
| Saved Searches | The comma-separated saved search names or UUIDs to fetch alerts for (up to 50). Leave empty to stream all stream-enabled saved searches; the first-fetch backfill covers all of the key's saved searches. |
| Entity Types | The cyber entity types to keep on fetched alerts. |
| Include Event Context | Whether to store the live brief, intel agents and predictive intelligence text in the dataset. |
| First Fetch Time | The time range to fetch alerts from on the first fetch, for example "1 day" or "12 hours". |
| Max Fetch | The maximum number of alerts to fetch per source (backfill and stream) in each fetch cycle. |
| Include Alert Updates | Whether to fetch alert updates as well as new alerts. |
| Create TIM Indicators | Whether to create TIM indicators from the cyber entities on fetched alerts. |
| Indicator Reputation | The reputation given to indicators. CVEs with a CVSS score are scored from the CVSS score instead (4.0 and above Bad, above 0 Suspicious). |
| Source Reliability | The reliability of the source providing the intelligence data. |
| Traffic Light Protocol Color | The Traffic Light Protocol (TLP) designation to apply to TIM indicators. |
| Tags | The comma-separated tags to add to indicators. |
| Fetch Events | Whether to collect alerts into the dataset. |
| Events Fetch Interval | The interval, in minutes, at which to poll CTTI for new alerts. |

API keys expire (they are JWTs with no refresh). When CTTI rejects the key, collection stops and the instance health shows the error until a new key is entered.

#### Support

- If you have questions or concerns about the content you’re receiving, please reach out for support at [https://www.dataminr.com/dataminr-support#support](https://www.dataminr.com/dataminr-support#support), OR email your Dataminr Customer Success Manager.
