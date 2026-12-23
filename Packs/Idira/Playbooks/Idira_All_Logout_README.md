Ends all of the user's active sessions and cookies in the Idira Identity Security Platform, forcing them to sign in again.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* IdiraIdentityResponse

### Scripts

This playbook does not use any scripts.

### Commands

* idira-identity-response-force-logout

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| UserID | The Idira Identity user unique ID. Defaults to the user ID of the issue. Use the idira-identity-response-get-user-by-name command to resolve a username to its unique ID. | ${issue.userid} | Required |
| AutoLogout | Whether to log the user out automatically, without manual approval. Possible values: True, False. When False, an analyst must approve the logout before it runs. | False | Optional |
| ProtectedUsers | A list of user IDs, separated by commas without spaces, that must never be locked or logged out by this playbook, for example administrators and service accounts. Use the same identifier format as UserID. If the user is on this list, the playbook skips the action. |  | Optional |

## Playbook Outputs

---
There are no outputs for this playbook.

## Playbook Image

---

![Idira - All Logout](../doc_files/Idira_All_Logout.png)
