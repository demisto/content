Note: Netskope has deprecated the legacy single-step API token generation process. All new and migrated tenants must use **RBACv3** to create API tokens through **Service Accounts**.
[For instructions, see the Integration Documentation.](https://xsoar.pan.dev/docs/reference/integrations/netskope-api-v2)

To use the destination profile commands, add the `/api/v2/profiles/destinations` endpoint to the token scope of the Service Account (**Settings > Administration > Administrators & Roles > Administrators > Service Account**) with the **Read** or **Read + Write** privilege.
