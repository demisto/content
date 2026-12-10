Validates how serious a CVE is by measuring public conversation and spikes in KOAT, and adds a cited summary of what is being said (exploitation claims, proof-of-concept availability, targeted sectors, reported victims, advisories, patch status). Conversation volume is a supporting signal for prioritization, not a severity verdict; confirm technical facts against the vendor advisory and your own telemetry.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* KOAT MCP

### Scripts

* DeleteContext
* KOATCheckInputs
* Print

### Commands

* koat-chatter-check
* koat-context-summary

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| CVE | CVE ID to validate, for example CVE-2026-0001. Required. |  | Required |
| LookbackDays | Recent window in days (1-31). | 7 | Optional |
| BaselineDays | Baseline window in days before the recent window (1-31). | 23 | Optional |
| SpikeThreshold | Recent/baseline daily-rate ratio above 1 at or above which the level is Spike. | 3 | Optional |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| KOAT.Chatter.Level | None, Normal, Elevated or Spike. Empty when KOAT could not be queried. | string |
| KOAT.Chatter.SpikeRatio | Recent daily rate divided by baseline daily rate. Empty when there is no baseline. | number |
| KOAT.Chatter.RatioText | Readable ratio, for example 3.2x baseline, or new topic, no baseline. | string |
| KOAT.Chatter.RecentCount | Documents in the recent window. | number |
| KOAT.Chatter.BaselineCount | Documents in the baseline window. | number |
| KOAT.Summary.Text | What is being said, as markdown with source links. Untrusted text from the web. | string |
| KOAT.Inputs.Valid | true when the required inputs are present and safe to query. | string |
| KOAT.Inputs.Problem | What is wrong with the inputs, when they are not valid. | string |

## Playbook Image

---

![KOAT - CVE Threat Validation](../doc_files/KOAT_-_CVE_Threat_Validation.png)
