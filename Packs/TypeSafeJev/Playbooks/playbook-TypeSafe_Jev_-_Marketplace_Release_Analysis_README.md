Review a batch of Marketplace releases with TypeSafe Jev using the supplied source notes, installed versions and observed enabled integrations. Return all Jev answers for validation by the parent playbook.

This playbook is available in Cortex XSIAM only.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* TypeSafe Jev

### Scripts

* DeleteContext
* TypeSafeJevMarketplaceAssessment

### Commands

* jev-evaluate

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| BatchJSON | One serialized review batch: items, StateJSON and QuestionsJSON. |  | Required |
| JevModel | TypeSafe Jev model alias used for this batch. |  | Required |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| TypeSafeJevMarketplace.AnalystBatch | Wrapped Jev batch answers returned to the parent validator. | Unknown |

## Playbook Image

---

![TypeSafe Jev - Marketplace Release Analysis](../doc_files/TypeSafe_Jev_-_Marketplace_Release_Analysis.png)

## Safety

This sub-playbook does not install packs or manage cases. It treats release notes and tenant inventory as untrusted evidence and delegates all response validation and tenant changes to the parent workflow. Each batch starts by clearing leftover batch context from an earlier loop iteration or retry.
