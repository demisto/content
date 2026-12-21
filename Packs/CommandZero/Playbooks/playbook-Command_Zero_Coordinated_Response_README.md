Template for end-to-end containment across Command Zero and your own stack.

Submits an alert, waits for the verdict, executes a native Command Zero
response action on a qualifying verdict, then hands off to your own
containment tasks — ticketing, on-call notification, network-layer response.
A single War Room note records the verdict, the Command Zero action, and
everything your stack did.

By default an analyst must approve the Command Zero response action in a
manual task before it runs. Set AutoRespond to True to run it without
approval. If the action fails or does not finish, the playbook posts a note
saying so, then continues to your containment tasks.

HOW TO USE THIS PLAYBOOK

1. Make a copy. This ships as a template and is overwritten on pack upgrade.
2. Find the task named "ADD YOUR CONTAINMENT TASKS HERE" and insert your own
   tasks or sub-playbook after it.
3. Have those tasks write their outcomes to the context key
   "ThirdPartyActions" as a JSON array. Each entry may contain system,
   action, target, status, and reference. For example:
   [{"system":"ServiceNow","action":"Incident raised",
     "target":"user@example.com","status":"completed",
     "reference":"INC0012345"}]
4. Anything in ThirdPartyActions appears in the final note. If you set
   nothing, the note simply omits that section.

If you already have your own orchestration, you do not need this playbook —
call "Command Zero - Investigate and Respond" as a sub-playbook instead and
post the note yourself with cmdzero-investigation-note.

This playbook does not modify incident, alert, or investigation fields.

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
| ActionableVerdict | The verdict label that qualifies the investigation for containment.<br/>Command Zero returns verdict as an array of labels; containment runs when<br/>this value appears among them. | Malicious | Optional |
| AutoRespond | Whether to run the Command Zero response action without analyst approval. When False \(the default\), an analyst must approve the action in a manual task before it runs. | False | Optional |
| RemediationTemplateId | Remediation template for the native Command Zero action. Use<br/>cmdzero-remediation-template-list to find available templates. Leave<br/>empty to run your own containment tasks without a native action. |  | Optional |
| RemediationSubjectType | Subject type for the native action, matching the template's subjectType. |  | Optional |
| RemediationSubjectValue | The target of the native action. |  | Optional |
| RemediationJustification | Justification recorded in the Command Zero audit trail for the native<br/>action. | Automated containment following a qualifying Command Zero verdict. | Optional |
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
| CommandZero.Remediation.governanceOutcome | Whether the native action was executed, blocked, or conflicted. | string |
| ThirdPartyActions | Containment actions taken in your own stack, as populated by the tasks<br/>you insert. Included in the War Room note. | unknown |

## Playbook Image

---

![Command Zero - Coordinated Response](../doc_files/Command_Zero_-_Coordinated_Response.png)
