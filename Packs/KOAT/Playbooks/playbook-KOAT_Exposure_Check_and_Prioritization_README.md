Finds which assets are exposed to a vulnerable product (below the fixed build, with the triggering configuration present), then adds KOAT conversation volume, spike and a cited summary, and records a verdict: Critical when assets are exposed and conversation is a Spike, High when exposed (High, KOAT signal unavailable, when KOAT could not be reached), Review when no asset is confirmed exposed but some could not be assessed, Informational otherwise. With a CVE, conversation is measured on the CVE alone. Needs the asset inventory as JSON in InventoryJson. Conversation volume is a supporting signal, not proof of compromise.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* KOAT MCP

### Scripts

* DeleteContext
* KOATCheckInputs
* KOATExposureMatch
* Print
* Set

### Commands

* koat-chatter-check
* koat-context-summary

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| Product | Product or appliance name, for example NetScaler. Required. |  | Required |
| Vendor | Optional vendor name, for example Citrix. Narrows the asset match. |  | Optional |
| CVE | Optional CVE ID; when set, conversation about the CVE is measured instead of the product. |  | Optional |
| FixedVersions | Comma-separated fixed builds, one per branch, for example 14.1-73.41,13.1-64.28. Empty skips the version check. |  | Optional |
| Precondition | Optional asset field that must be true to be exposed, for example saml_configured. |  | Optional |
| InventoryJson | Required. JSON list of assets to check, for example from a CMDB export or a Cortex asset query. Each asset needs name, vendor or product, version and internet_facing, plus any Precondition field. |  | Required |
| LookbackDays | Recent window in days (1-31). | 3 | Optional |
| BaselineDays | Baseline window in days before the recent window (1-31). | 14 | Optional |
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
| KOAT.Exposure.Matched | Assets matching the product. | number |
| KOAT.Exposure.ExposedCount | Exposed assets. | number |
| KOAT.Exposure.ReviewCount | Assets that could not be assessed (no fixed build for their branch, or the precondition field is missing). | number |
| KOAT.Exposure.InternetFacingExposed | Exposed internet-facing assets. | number |
| KOAT.Exposure.Assets | Matching assets with status and reason. | unknown |
| KOAT.Exposure.Verdict | Critical, High, High (KOAT signal unavailable), Review or Informational. | string |

## Playbook Image

---

![KOAT - Exposure Check and Prioritization](../doc_files/KOAT_-_Exposure_Check_and_Prioritization.png)
