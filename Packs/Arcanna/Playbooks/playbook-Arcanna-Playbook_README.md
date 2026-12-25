Sub-playbook that sends an incident to Arcanna for AI analysis and retrieves the decision. It can be used inside existing production playbooks.

1. Build JSON package - Prepares the incident data in JSON format.
2. Send event to Arcanna - Submits the event for analysis.
3. Get Arcanna response - Retrieves the Arcanna decision and maps it to the Arcanna incident fields used by the layouts and the Arcanna dashboard.

When the *CollectFeedback* input is True, the playbook also:

4. Get job decision set - Retrieves the decisions available for the Arcanna job.
5. Get analyst input for Arcanna feedback - Asks the assigned analyst for the expected decision. The playbook waits until the form is answered.
6. Send feedback to Arcanna - Sends the analyst feedback to Arcanna.

If a step fails, the error is written to the *Arcanna error message* incident field and to the *Arcanna.PlaybookError* output, and the playbook ends at "Done - Arcanna error".

## Setup

Before running the playbook for the first time:

1. **In Arcanna**, create an API key and an AI job that receives the events sent from Cortex XSOAR. The playbook sends the whole incident as `{"incident": <incident fields>}`, so configure the job's input fields accordingly. Note the job ID, which is shown in the URL bar after you open the job.
2. **In Cortex XSOAR**, configure an instance of the **Arcanna.AI** integration with the Arcanna server URL and the API key. *SSL Certificate verification* is enabled by default. Clear it only if your Arcanna server uses a self-signed certificate.
3. **Set the playbook inputs** in the parent playbook task, or in this playbook's inputs:
   - *job_id* (required) - The ID of the Arcanna job from step 1.
   - *CollectFeedback* - Set to True to ask an analyst for feedback on each Arcanna decision and send it to Arcanna. The playbook then waits until the analyst answers the form. Leave it False for fully automated runs.
   - *FeedbackAssignee* - When *CollectFeedback* is True, the user or role that answers the feedback form. The default is the incident owner, so set a user or role if your incidents are not assigned to an owner when the playbook runs. The form has an SLA of 1 day.
4. **Add the Arcanna incident fields to your incident layouts.** The fields are available for all incident types, but they appear on an incident only when they are added to the layout of its incident type: *Arcanna decision*, *Arcanna decision confidence score*, *Arcanna outlier flag*, *Arcanna bucket state*, *Arcanna Event ID*, *Arcanna job ID*, *Arcanna Feedback*, *Arcanna Feedback User* and *Arcanna error message*.
5. **(Optional) Handle errors in the parent playbook.** Check the *Arcanna.PlaybookError* output, or the *Arcanna error message* incident field, to tell a failed run from a run that returned a decision.

The *Get Arcanna response* task polls Arcanna every 10 seconds for up to 60 seconds. If your Arcanna job usually takes longer to return a decision, increase the *interval* and *timeout* arguments of that task in a copy of the playbook.

## Dependencies
There are no dependencies on other playbooks.

### Sub-playbooks
No Sub-playbooks.

### Integrations
This playbook uses ArcannaAi integration.

### Scripts
* DeleteContext
* Set
* GetErrorsFromEntry

### Commands
* arcanna-send-event
* arcanna-get-event-status
* arcanna-get-decision-set
* arcanna-send-event-feedback

## Playbook Inputs
---

| **Name** | **Description** | **Required** |
| --- | --- | --- |
| job_id | Job ID from Arcanna (visible in the URL bar after clicking on an AI Job title). | Yes |
| CollectFeedback | Whether to ask an analyst for feedback on the Arcanna decision and send it to Arcanna. When True, the playbook waits until the assigned analyst answers the form. When False, the playbook ends after retrieving the decision. Possible values are True and False. Default is False. | Optional |
| FeedbackAssignee | The user or role assigned to the analyst feedback form. Used only when CollectFeedback is True. Default is the incident owner. | Optional |

## Playbook Outputs
---

| **Path** | **Description** | **Type** |
| --- | --- | --- |
| Arcanna.GetEventDetails.result_label | The decision returned by Arcanna. | string |
| Arcanna.GetEventDetails.confidence_score | The confidence score of the Arcanna decision. | number |
| Arcanna.SendEventDetails.event_id | The ID Arcanna assigned to the event. | string |
| Arcanna.PlaybookError | The errors that stopped the playbook. Empty when the playbook completed successfully. | unknown |

## Playbook Image
---
![Arcanna-Playbook](../doc_files/Arcanna-Playbook_image.png)
