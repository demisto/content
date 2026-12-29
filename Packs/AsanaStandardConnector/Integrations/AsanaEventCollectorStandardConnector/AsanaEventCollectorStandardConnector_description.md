## Asana Event Collector

This integration is configured from the **Asana** connector. It uses the connector's Service Account token, the same credential used by Security Posture and Identity Posture.

### Prerequisites

- The Asana organization must be on **Enterprise+**, **Legacy Enterprise**, or **Enterprise** with the **Compliance Management** add-on. Asana provides the Audit Log API only on these plans.
- The token must belong to an Asana **Service Account**. In the Asana Admin Console, go to **Apps** > **Service accounts**, add a service account, and copy its token. The Audit Log API does not accept personal access tokens of regular users.
- Under **Permission scopes**, give the Service Account the **Audit Logs** scope, or **Full Permissions**. Security Posture and Identity Posture require Full Permissions.

### Workspace GIDs

Leave **Workspace GIDs** empty to collect from every organization the Service Account can access. This requires **Full Permissions**, because listing workspaces is a standard API endpoint. To collect from specific organizations only, enter their IDs (GIDs), separated by commas. This works with the Audit Logs scope alone.

### Notes

- Asana keeps audit log events for 90 days. Events older than 90 days cannot be collected.
- The first fetch collects events created from that moment on. Earlier events are not collected.
- Events are stored in the `asana_asana_raw` dataset.
