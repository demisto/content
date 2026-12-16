<~XSIAM>

## Overview

Asana is a work management platform that helps teams organize, track and manage their work.
This pack enables the normalization of Asana audit log events ingested into Cortex XSIAM via API-based collection.
The normalized data can then be queried and used for investigation and analysis in Cortex XSIAM.

## This pack includes

Data normalization capabilities:

* Rules for modeling Asana audit log events that are ingested via the API into Cortex XSIAM.
  * The ingested Asana logs can be queried in XQL Search using the *`asana_asana_raw`* dataset.

## Supported log categories

| Category                                                                      | Category Display Name |
|:------------------------------------------------------------------------------|:----------------------|
| [Audit Log](https://developers.asana.com/reference/audit-log-api)             | Audit Log             |

***

## Data Collection

### Asana side

The Asana audit log API is available on the Asana Enterprise and Enterprise+ plans.

1. In the Asana **Admin Console**, navigate to **Apps** > **Service accounts**.
2. Click **Add service account**, give it a name and select the permission scopes.
3. Copy the generated token. It is used as the access token in Cortex XSIAM.

For more information, see the [Asana audit log API documentation](https://developers.asana.com/docs/audit-log-api).

### Cortex XSIAM side

1. Navigate to **Settings** > **Configuration** > **Data Collection** > **Automation & Feed Integrations**.
2. Search for **Asana** and click **Add Instance**.
3. Enter the service account token as the access token, and enable **Fetch events**.

</~XSIAM>
