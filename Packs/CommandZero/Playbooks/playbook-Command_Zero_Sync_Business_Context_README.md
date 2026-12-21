Pushes business context from this SOAR into Command Zero, so investigations
are enriched with what you know about your users, hosts and applications that
Command Zero cannot discover by querying your systems.

The sync is idempotent. It looks for an existing upload with the same name and
replaces it if found, creating one only the first time. Run it on a schedule
and you get one upload that stays current, not a new upload every run.

Replacing is a full replacement of the records, never a merge, so supply the
complete set each time. The previous version stays active for new
investigations until the replacement finishes processing.

HOW TO USE THIS PLAYBOOK

1. Produce your context records as a JSON array and pass them in as the
   Records input. They can come from anywhere — an XSOAR list, a CMDB
   integration, an HR export.
2. Describe them with the Schema input: a JSON array of path/type
   annotations. At least two are required, and at least one must map to a
   subject type such as EMAIL_ADDRESS or HOST_NAME.
3. Give the upload a stable UploadName. That name is the sync key, so keep it
   the same across runs and avoid apostrophes in it.
4. Schedule the playbook as a job for a recurring sync.

Watchlists and Exclusions are not yet available in the Command Zero API. When
they are, they belong alongside this playbook.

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

* cmdzero-business-context-list
* cmdzero-business-context-replace
* cmdzero-business-context-results
* cmdzero-business-context-upload

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| UploadName | A stable, descriptive name identifying the source system and data type,<br/>such as "HR User Directory" or "ServiceNow CMDB Servers". This name is the<br/>sync key: keep it the same across runs so the upload is replaced rather<br/>than duplicated. Avoid apostrophes, which break the lookup filter. |  | Required |
| Records | JSON array of objects holding your context data. Each object should<br/>contain at least one field that maps to a subject type in the schema.<br/>Supply the complete set every run — a replace does not merge. |  | Required |
| Schema | JSON array of annotations mapping paths in your records to Command Zero<br/>catalog types. At least two are required, and at least one must map to a<br/>subject type such as EMAIL_ADDRESS or HOST_NAME. For example<br/>\[\{"path":"email","type":"EMAIL_ADDRESS"\},\{"path":"department","type":"TEXT"\}\]. |  | Required |
| Description | Optional description providing additional context. |  | Optional |
| WaitForProcessing | Whether to wait for the upload to finish processing before completing.<br/>Context is not applied to investigations until it is ready. | true | Optional |

## Playbook Outputs

---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| CommandZero.BusinessContextUpload.id | Upload unique identifier. | string |
| CommandZero.BusinessContextUpload.name | Human-readable name for this upload. | string |
| CommandZero.BusinessContextUpload.status | Processing status. One of processing, ready, or failed. | string |
| CommandZero.BusinessContextUpload.recordCount | Number of records in this upload. | number |
| CommandZero.BusinessContextUpload.subjectTypes | Subject types identified in this upload. | unknown |

## Playbook Image

---

![Command Zero - Sync Business Context](../doc_files/Command_Zero_-_Sync_Business_Context.png)
