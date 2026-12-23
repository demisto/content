Locks the user in the Idira Identity Security Platform, blocking them from authenticating. To reverse this action, run the Idira - Unlock User playbook.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* IdiraIdentityResponse

### Scripts

This playbook does not use any scripts.

### Commands

* idira-identity-response-lock-user

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| UserID | The Idira Identity user unique ID. Defaults to the user ID of the issue. Use the idira-identity-response-get-user-by-name command to resolve a username to its unique ID. | ${issue.userid} | Required |
| AutoLock | Whether to lock the user automatically, without manual approval. Possible values: True, False. When False, an analyst must approve the lock before it runs. Keep False when this playbook is attached to failed-login or failed-MFA alerts, because the user ID in those alerts is the account that was attempted, not necessarily the attacker. | False | Optional |
| ProtectedUsers | A list of user IDs, separated by commas without spaces, that must never be locked or logged out by this playbook, for example administrators and service accounts. Use the same identifier format as UserID. If the user is on this list, the playbook skips the action. |  | Optional |

## Playbook Outputs

---
There are no outputs for this playbook.

## Playbook Image

---

![Idira - Lock User](../doc_files/Idira_Lock_User.png)
