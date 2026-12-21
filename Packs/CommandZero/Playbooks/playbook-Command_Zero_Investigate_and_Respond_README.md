Submits an alert to Command Zero for automated investigation, waits for the
verdict, and when the verdict matches the configured label, executes a native
Command Zero response action. The verdict and the outcome of the response
action are written to the War Room as a single note.

By default an analyst must approve the response action in a manual task
before it runs. Set AutoRespond to True to run it without approval. If the
action fails or does not finish, the playbook posts a note saying so, rather
than finishing as if no action was needed.

Response action governance is enforced by Command Zero, not by this playbook.
An action that is blocked or that conflicts with another action is reported in
the note with the reason; the playbook does not fail and does not retry.

No incident, alert, or investigation fields are modified.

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
* cmdzero-remediation-create
* cmdzero-remediation-results

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| AlertData | The Command Zero alert: a JSON object holding the detection you want<br/>investigated. This is not the Cortex case the playbook is running on —<br/>nothing is read from it automatically, so map in whatever you want<br/>submitted.<br/><br/>Where the case came from a fetching integration, the incident's rawJSON<br/>usually holds the original untouched payload, which is the case where<br/>AlertSchema can name a catalog type. Anything Cortex has mapped, or that<br/>a playbook assembled, is reshaped and needs annotations instead.<br/><br/>Required unless TemplateId is supplied. |  | Optional |
| AlertSchema | Either a JSON array of path/type annotations describing where the values<br/>are in your own data, or a known catalog type string.<br/><br/>Use a catalog type only when the payload still matches that entry's<br/>expected shape. If the alert has been reshaped on its way into Cortex,<br/>supply annotations instead. |  | Optional |
| AlertType | The kind of alert this is, for example EmailMalwareDetected. Required<br/>when AlertSchema is omitted, and when AlertSchema is a JSON array of<br/>annotations. Must NOT be set when AlertSchema is a catalog type string. |  | Optional |
| Description | Detailed description of the investigation. Required when submitting<br/>AlertType and AlertData without an AlertSchema. |  | Optional |
| TemplateId | Investigation template ID, for template-based investigations. Use instead<br/>of AlertData and AlertSchema. |  | Optional |
| Leads | JSON array of lead objects when using TemplateId. |  | Optional |
| Title | Optional title override for the investigation. |  | Optional |
| ActionableVerdict | The verdict label that qualifies the investigation for a response action.<br/>Command Zero returns verdict as an array of labels; the response runs when<br/>this value appears among them. | Malicious | Optional |
| AutoRespond | Whether to run the response action without analyst approval. When False \(the default\), an analyst must approve the action in a manual task before it runs. | False | Optional |
| RemediationTemplateId | Remediation template to execute on a qualifying verdict. Use<br/>cmdzero-remediation-template-list to find available templates. When empty,<br/>no response action is attempted and the playbook posts the verdict only. |  | Optional |
| RemediationSubjectType | Subject type for the response action, matching the template's subjectType.<br/>For example MICROSOFT_ENTRA_USER_PRINCIPAL_NAME. |  | Optional |
| RemediationSubjectValue | The target of the response action, such as a user principal name or a<br/>device ID. |  | Optional |
| RemediationJustification | Justification recorded in the Command Zero audit trail for the response<br/>action. | Automated response to a qualifying Command Zero verdict. | Optional |
| PollingInterval | Seconds between polls while waiting for the verdict. | 60 | Optional |
| PollingTimeout | Seconds to wait for a verdict before giving up. | 3600 | Optional |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| CommandZero.Investigation.id | Investigation unique identifier. | string |
| CommandZero.Investigation.verdict | Verdict labels assigned by Command Zero. | unknown |
| CommandZero.Investigation.severity | Investigation severity. | string |
| CommandZero.Investigation.confidenceLevel | Confidence in the investigation findings. | string |
| CommandZero.Investigation.consoleUrl | Direct link to the investigation in the Command Zero console. | string |
| CommandZero.Remediation.id | Remediation unique identifier, when a response action was attempted. | string |
| CommandZero.Remediation.governanceOutcome | Whether the response action was executed, blocked, or conflicted. | string |
| CommandZero.Remediation.undoTemplateId | Template that reverses the action, when it is reversible. | string |

## Playbook Image

---

![Command Zero - Investigate and Respond](../doc_files/Command_Zero_-_Investigate_and_Respond.png)
