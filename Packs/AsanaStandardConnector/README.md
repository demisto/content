# Asana Standard Connector

## What does this pack do?

This pack backs the **Log Collection** capability of the **Asana** unified connector. It contains:

- **Asana Event Collector** - collects Asana audit log events, including the login events `user_login_succeeded`, `user_login_failed` and `user_logged_out`. Events are stored in the `asana_asana_raw` dataset.

The collector uses the Service Account token of the Asana connector, the same credential used by Security Posture and Identity Posture. Configure it from the Asana connector page.

## Requirements

- The Asana organization must be on Enterprise+, Legacy Enterprise, or Enterprise with the Compliance Management add-on. Asana provides the Audit Log API only on these plans.
- The token must belong to an Asana Service Account. The Audit Log API does not accept personal access tokens of regular users.
- The Service Account needs the **Audit Logs** scope, or **Full Permissions**. To collect from every organization (Workspace GIDs left empty), it needs **Full Permissions**, because listing workspaces is a standard API endpoint. Security Posture and Identity Posture already require Full Permissions.
- Asana keeps audit log events for 90 days. Events older than 90 days cannot be collected.
