Runs on Dataminr CTTI Alert issues. Each enrichment is its own task and can be turned off: match reasons, a live brief refresh when the fetched alert had none, and one task each for vulnerabilities, malware (with YARA rules), threat actors and IOCs (IP addresses, URLs, ASNs, hashes). The entity tasks create the TIM indicators and link them to the issue. Then Update Live Briefs - Dataminr CTTI copies the newest live brief onto older open issues of the same event. The tasks share the instance's CTTI API key, so running side by side gives control, not speed.

The **Enrich Issue - Dataminr CTTI** trigger starts this playbook on every new Dataminr CTTI Alert issue (the trigger is on by default). Which alerts become issues is set by the instance's **Alert Severities** parameter, not here.

It first checks that a Dataminr CTTI instance is enabled. If none is, it writes a War Room note and stops.

| **Task** | **Runs when** | **Writes** |
| --- | --- | --- |
| Match reasons | The alert matched a saved search. | Match Reasons |
| Refresh the live brief | The live brief is empty or N/A and the issue has an Event ID. | Live brief, intel agents, predictive intelligence, mitigations, and their timestamp, only if CTTI has a newer copy. |
| Vulnerabilities | The alert has CVEs. | The vulnerabilities table; creates and links the CVE indicators. |
| Malware | The alert has malware. | The malware table and YARA rules; creates and links the malware indicators. |
| Threat actors | The alert has threat actors. | The threat actors table; creates and links the threat actor indicators. |
| IOCs | The alert has IP addresses, URLs, ASNs or hashes. | Their tables; creates and links their indicators. |

To skip one, turn off its task. Each task continues on error: a failure in one does not stop the others, and a War Room note says an enrichment failed.

**Load:** the tasks run side by side for control, not speed. They share the instance's CTTI API key, which CTTI throttles at about one request per second. Overlapping requests are retried with backoff; a task that still fails shows the throttling error and the others go on. An issue typically makes 2 to 6 CTTI calls (at most 9).

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

* Update Live Briefs - Dataminr CTTI

### Integrations

This playbook does not use any integrations.

### Scripts

* DataminrCTTIEnrichIssue
* Exists
* Print

### Commands

This playbook does not use any commands.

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

![Enrich Issue - Dataminr CTTI](../doc_files/Enrich_Issue_-_Dataminr_CTTI.png)
