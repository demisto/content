Checks a watch list of vendors in KOAT for vulnerability and exploitation conversation, compares each with its baseline, and records a report with cited summaries for the vendors that are spiking. Says so plainly when the check failed or some vendors could not be checked, rather than reporting a quiet day. Meant to run on a schedule (daily). Conversation volume is a supporting signal, not proof of compromise.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* KOAT MCP

### Scripts

* DeleteContext
* KOATVendorWatch
* Print

### Commands

This playbook does not use any commands.

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| Vendors | Comma-separated vendors to watch. Required. | Citrix,Palo Alto Networks,Fortinet,Microsoft | Required |
| LookbackDays | Recent window in days (1-31). | 1 | Optional |
| BaselineDays | Baseline window in days before the recent window (1-31). | 14 | Optional |
| SpikeThreshold | Recent/baseline daily-rate ratio above 1 at or above which a vendor is a Spike. | 3 | Optional |
| MaxSummaries | How many spiking vendors get a cited summary. | 2 | Optional |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| KOAT.Watch.Checked | Vendors checked, including any that failed. | number |
| KOAT.Watch.SpikeCount | Vendors whose conversation is a Spike. | number |
| KOAT.Watch.Spiking | Names of the spiking vendors. | unknown |
| KOAT.Watch.ErrorCount | Vendors that could not be checked. | number |
| KOAT.Watch.Failed | Names of the vendors that could not be checked. | unknown |
| KOAT.Watch.Results | Per-vendor level and counts, most urgent first. | unknown |
| KOAT.Watch.Report | Markdown report with a table and cited summaries. Untrusted text from the web. | string |

## Playbook Image

---

![KOAT - Daily Vendor Watch](../doc_files/KOAT_-_Daily_Vendor_Watch.png)
