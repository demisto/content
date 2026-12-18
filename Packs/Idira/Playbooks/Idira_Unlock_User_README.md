Unlocks the user in the Idira Identity Security Platform, reversing a lock or disable action and restoring their ability to authenticate.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* IdiraIdentityResponse

### Scripts

This playbook does not use any scripts.

### Commands

* idira-identity-response-unlock-user

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| UserID | The Idira Identity user unique ID to unlock. This playbook has no default, because no alert in the pack should unlock its own user; run it manually or from a parent playbook that passes the user explicitly. Use the idira-identity-response-get-user-by-name command to resolve a username to its unique ID. |  | Required |
| AutoUnlock | Whether to unlock the user automatically, without manual approval. Possible values: True, False. When False, an analyst must approve the unlock before it runs. Keep False so accounts that were locked or disabled on purpose are not restored by mistake. | False | Optional |

## Playbook Outputs

---
There are no outputs for this playbook.

## Playbook Image

---

![Idira - Unlock User](../doc_files/Idira_Unlock_User.png)
