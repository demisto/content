Submits an alert to Command Zero for automated investigation, waits for the
verdict, and writes the full investigation summary to the War Room as a note.

No response action is requested by this playbook, and no
incident, alert, or investigation fields are modified. Use
"Command Zero - Investigate and Respond" when a native response action should
follow a qualifying verdict.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* CommandZero

### Scripts

* IsIntegrationAvailable
* PrintErrorEntry

### Commands

* cmdzero-investigation-create
* cmdzero-investigation-note
* cmdzero-investigation-results
* cmdzero-remediation-list

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| AlertData | The Command Zero alert: a JSON object holding the detection you want<br/>investigated. This is not the Cortex case the playbook is running on —<br/>nothing is read from it automatically, so map in whatever you want<br/>submitted.<br/><br/>Where the case came from a fetching integration, the incident's rawJSON<br/>usually holds the original untouched payload, which is the case where<br/>AlertSchema can name a catalog type. Anything Cortex has mapped, or that<br/>a playbook assembled, is reshaped and needs annotations instead.<br/><br/>Required unless TemplateId is supplied. |  | Optional |
| AlertSchema | Either a JSON array of path/type annotations describing where the values<br/>are in your own data, or a known catalog type string such as<br/>RECORDED_FUTURE_PLAYBOOK_ALERT.<br/><br/>Use a catalog type only when the payload still matches that entry's<br/>expected shape. If the alert has been reshaped on its way into Cortex —<br/>by a classifier, a mapper, or a playbook — supply annotations instead, so<br/>Command Zero is told where the values actually are. |  | Optional |
| AlertType | The kind of alert this is, for example EmailMalwareDetected. Required<br/>when AlertSchema is omitted, and when AlertSchema is a JSON array of<br/>annotations. Must NOT be set when AlertSchema is a catalog type string. |  | Optional |
| Description | Detailed description of the investigation. Required when submitting<br/>AlertType and AlertData without an AlertSchema. |  | Optional |
| TemplateId | Investigation template ID, for template-based investigations. Use instead<br/>of AlertData and AlertSchema. |  | Optional |
| Leads | JSON array of lead objects when using TemplateId. For example<br/>\[\{"type":"EMAIL_ADDRESS","value":"user@example.com"\}\]. |  | Optional |
| Title | Optional title override for the investigation. |  | Optional |
| PollingInterval | Seconds between polls while waiting for the verdict. | 60 | Optional |
| PollingTimeout | Seconds to wait for a verdict before giving up. | 3600 | Optional |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| CommandZero.Investigation.id | Investigation unique identifier. | string |
| CommandZero.Investigation.action | Whether the alert created a new investigation or merged into one. | string |
| CommandZero.Investigation.verdict | Verdict labels assigned by Command Zero. | unknown |
| CommandZero.Investigation.severity | Investigation severity. | string |
| CommandZero.Investigation.confidenceLevel | Confidence in the investigation findings. | string |
| CommandZero.Investigation.status | Investigation status. | string |
| CommandZero.Investigation.summary | Markdown findings summary. | string |
| CommandZero.Investigation.consoleUrl | Direct link to the investigation in the Command Zero console. | string |

## Playbook Image

---

![Command Zero - Investigate Alert](../doc_files/Command_Zero_-_Investigate_Alert.png)
