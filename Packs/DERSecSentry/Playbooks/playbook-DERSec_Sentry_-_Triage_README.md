Summarizes the DERSec Sentry context of an issue into the War Room, fills the empty DERSec Sentry custom fields from the issue description, and checks whether the source address has sent unsafe commands to several DER devices in the hour before the issue. When it has, the issue is raised to High. High and Critical issues then run DERSec Sentry - High Severity Response. This is the default playbook of the DERSec Sentry Alert type, and the playbook trigger DERSec Sentry - Triage runs it in Cortex XSIAM.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

* DERSec Sentry - High Severity Response

### Integrations

This playbook does not use any integrations.

### Scripts

* DERSecSentryContext
* DERSecSentrySourceActivity

### Commands

This playbook does not use any commands.

## Playbook Inputs

---
There are no inputs for this playbook.

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| DERSecSentry.Context | The DERSec Sentry context of the issue. | unknown |
| DERSecSentry.SourceActivity | The recent DERSec Sentry activity of the issue's source address. | unknown |

## Playbook Image

---

![DERSec Sentry - Triage](../doc_files/DERSec_Sentry_-_Triage.png)
