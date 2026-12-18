Copies this issue's live brief and its timestamp onto the older open issues of the same CTTI event. The copied brief links to the newer alert.

It runs at the end of **Enrich Issue - Dataminr CTTI**. Issues of the same event are matched on the Event ID, and an older issue whose own live brief is newer is left alone. The copied brief keeps its link to the newer alert.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

This playbook does not use any integrations.

### Scripts

* Print
* SearchIncidentsV2

### Commands

* setIncident

## Playbook Inputs

---

| **Name** | **Description** | **Default Value** | **Required** |
| --- | --- | --- | --- |
| number_of_incidents_to_update | The number of older issues of the same event to update with the latest live brief. | 100 | Optional |

## Playbook Outputs

---
There are no outputs for this playbook.


## Playbook Image

---

![Update Live Briefs - Dataminr CTTI](../doc_files/Update_Live_Briefs_-_Dataminr_CTTI.png)
