## Databricks Audit Logs

Collects Databricks audit events, including login events, from the `system.access.audit` system table, using the SQL Statement Execution API.

### Prerequisites

1. Enable Unity Catalog on the workspace, and enable the `system.access` system schema.
2. **Databricks Workspace URL**: the first part of the address in your browser when you are logged in to the workspace, for example `https://<workspace>.cloud.databricks.com`.
3. **Warehouse ID**: the SQL warehouse that runs the audit query.
   1. In the left sidebar, click **SQL Warehouses**.
   2. Click the warehouse you want to use (for example, **Serverless Starter Warehouse**).
   3. Copy the ID shown in parentheses after the warehouse name, for example `Serverless Starter Warehouse (ID: abc123def4567890)`.
4. **Personal Access Token**: create it with the `sql` scope (or with no scope restriction), which allows it to call the SQL Statement Execution API.
   1. In your workspace, click your username in the upper-right corner and choose **Settings**.
   2. In the left menu, click **Developer**.
   3. Next to **Access tokens**, click **Manage**.
   4. Create a new token: give it a description and a lifetime, then copy the value right away. You cannot view it again later.
5. Give the user or service principal that owns the token:
   - The **CAN USE** permission on the warehouse, which allows it to run queries.
   - Unity Catalog permission to read `system.access.audit`.
   - (Optional) To include the SQL-definition keys in `request_params` (`function_info`, `view_definition`, `definition_json`, `managed_definition`), make the token owner an account admin or a member of the account-level `databricks_pii_access` group. Without this, those keys are left out of the events; all other fields are collected normally.

### Regions

Most audit events are available only in the region of their workspace, while account-level events are global. To cover several regions, configure one instance per region, using a warehouse in that region, and keep **Collect account-level events** enabled on exactly one of those instances.
