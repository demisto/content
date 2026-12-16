<~XSIAM>

## Overview

Snowflake is a cloud data platform for data warehousing, data lakes and data sharing.
This pack enables the normalization of Snowflake login history and query history data ingested into Cortex XSIAM via API-based collection.
The normalized data can then be queried and used for investigation and analysis in Cortex XSIAM.

## This pack includes

Data normalization capabilities:

* Rules for modeling Snowflake login history and query history logs that are ingested via the API into Cortex XSIAM.
  * The ingested Snowflake logs can be queried in XQL Search using the *`snowflake_snowflake_raw`* dataset.

## Supported log categories

| Category                                                                                   | Category Display Name |
|:-------------------------------------------------------------------------------------------|:----------------------|
| [Login History](https://docs.snowflake.com/en/sql-reference/functions/login_history)       | Login History         |
| [Query History](https://docs.snowflake.com/en/sql-reference/functions/query_history)       | Query History         |

***

## Data Collection

### Snowflake side

1. Use a dedicated Snowflake role for the integration, and set it as the **Default role to use** in the integration instance (or as the user's default role).
2. To collect the queries of all users, grant the role `MONITOR` or `OPERATE` on the warehouses where the queries run, or `MONITOR EXECUTION` on the account.
3. To collect the logins of all users, use a role that is allowed to monitor those users.
4. Grant the role `USAGE` on the warehouse set as the **Default warehouse to use** in the integration instance.

For more information, see the [Snowflake Information Schema documentation](https://docs.snowflake.com/en/sql-reference/info-schema).

### Cortex XSIAM side

1. Navigate to **Settings** > **Configuration** > **Data Collection** > **Automation & Feed Integrations**.
2. Search for **Snowflake** and click **Add Instance**.
3. Enter the account, credentials, default warehouse, database and role, and enable **Fetch events**.

</~XSIAM>
