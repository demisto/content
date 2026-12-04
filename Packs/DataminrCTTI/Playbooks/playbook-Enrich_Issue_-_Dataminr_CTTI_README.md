This playbook fills the Dataminr CTTI issue fields for an issue raised by a Dataminr CTTI correlation rule: the live brief, intel agents, predictive intelligence, match reasons, and one table per entity type (vulnerability, threat actor, malware, IP address, URL, ASN, hash). It runs the DataminrCTTIEnrichIssue script, and each step skips when the issue does not have its input. The correlation rule must map `eventid`, `dataminrcttialertid`, the matched saved searches and the `Dataminr CTTI Entity ...` fields with `alert_fields`. Adopt this playbook from the Playbook Catalog before running it. The Enrich Issue - Dataminr CTTI trigger ships disabled.

## Dependencies

This playbook uses the following sub-playbooks, integrations, and scripts.

### Sub-playbooks

This playbook does not use any sub-playbooks.

### Integrations

* Dataminr CTTI Event Collector

### Scripts

* DataminrCTTIEnrichIssue

### Commands

* dataminrctti-real-time-intelligence-get
* dataminrctti-match-reasons-get
* dataminrctti-alerts-get
* dataminrctti-entity-bulk-get

## Playbook Inputs

---
There are no inputs for this playbook.

## Playbook Outputs

---
There are no outputs for this playbook.

## Playbook Image

---

![Enrich Issue - Dataminr CTTI](../doc_files/Enrich_Issue_-_Dataminr_CTTI.png)
