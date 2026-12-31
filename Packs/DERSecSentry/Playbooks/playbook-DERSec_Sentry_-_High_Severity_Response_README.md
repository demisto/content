Responds to a High or Critical DERSec Sentry issue. Enriches the source IP address (reputation, endpoint and asset lookup), opens a ticket for the OT on-call team with ServiceNow v2 or Jira V3, and blocks the source IP address at the site firewall after an analyst approves it. Blocking uses Block IP - Generic v3 and an indicator tag that an External Dynamic List can serve to the firewall. Each step that needs an integration is skipped when that integration is not enabled.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

* Block IP - Generic v3
* Endpoint Enrichment - Generic v2.1
* IP Enrichment - Generic v2

### Integrations

* Jira V3
* ServiceNow v2

### Scripts

* DERSecSentryContext
* IsIntegrationAvailable

### Commands

* createNewIndicator
* jira-create-issue
* servicenow-create-ticket

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| SourceIP | The source IP address to enrich and block. Default is the DERSec Sentry Source IP field of the issue. | ${incident.dersecsentrysourceip} | Optional |
| InternalRange | A comma-separated list of internal IP ranges, in CIDR notation. Addresses in these ranges are treated as internal by the enrichment and block playbooks. Default is the PrivateIPs list. | lists.PrivateIPs | Optional |
| AutoBlock | Whether to block the source IP address without analyst approval. Set to True to skip the approval task. | False | Optional |
| AutoCommit | Whether Block IP - Generic v3 commits firewall changes automatically \(Yes or No\). | No | Optional |
| BlockListTag | The tag added to the source IP indicator and passed to Block IP - Generic v3. An External Dynamic List that serves indicators with this tag delivers the address to the site firewall. | DERSec Sentry Block | Optional |
| TicketSummaryPrefix | The text placed before the issue name in the ticket summary. | DERSec Sentry: | Optional |
| ServiceNowAssignmentGroup | The ServiceNow assignment group of the OT on-call team. |  | Optional |
| JiraProjectKey | The key of the Jira project of the OT on-call team. |  | Optional |
| JiraIssueType | The Jira issue type to open. | Task | Optional |

## Playbook Outputs

---
There are no outputs for this playbook.

## Playbook Image

---

![DERSec Sentry - High Severity Response](../doc_files/DERSec_Sentry_-_High_Severity_Response.png)
