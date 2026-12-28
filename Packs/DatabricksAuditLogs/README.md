# Databricks Audit Logs

This pack collects Databricks audit events, including login events, from the `system.access.audit` system table into Cortex, using the Databricks SQL Statement Execution API.

The events are stored in the `databricks_databricks_raw` dataset.

It is available only on the Cortex platform. Configure it from the **Databricks** connector, under the **Log Collection and Threat Detection** capability, or create an instance from the integration settings and enter the Personal Access Token in the instance.

## What does this pack contain?

- **Databricks Audit Logs** integration: the `fetch-events` collector and the `databricks-get-events` command.

## Notes

- `system.access.audit` is a Databricks system table in Public Preview. See [Audit log system table reference](https://docs.databricks.com/aws/en/admin/system-tables/audit-logs).
- Most audit events are available only in the region of their workspace, while account-level events are global. To cover several regions, configure one instance per region, and keep **Collect account-level events** enabled on exactly one of them.
