Keeps a Group-IB ASM incident that already exists in Cortex XSOAR in step with the record the
integration re-fetched, so the record opens no second incident.

## Behavior

For each incoming Group-IB ASM incident (issue, asset or leak), the script:

1. Reads the ASM identifier (`gibasmid`) of the incoming incident.
2. Finds the open Cortex XSOAR incidents with that identifier, page by page and without a time
   bound; when the incoming incident names a company, only that company's incidents.
3. Copies onto every duplicate the fields Group-IB ASM owns - the `gibasm*` custom fields, the
   Cortex fields the mapper fills from the record (such as External Status, External Category Name,
   Domain Name and CVE ID), the name, severity, occurrence time and details - through one
   `setIncident` call each. The name and severity are written with the rest, so a name or severity
   an analyst set by hand is replaced when the record next arrives changed. Fields Cortex XSOAR and
   the analyst own (owner, status, phase, due date, close notes) are left alone, and so is the
   **Remediation SLA**, which the triage playbook starts.
4. Closes every open duplicate when the incoming record carries a close reason in
   `GIB ASM Close Reason`. The integration instance writes one - `Resolved`, `False Positive`
   or `Other` - into a record whose ASM status is selected in **Close the incident when the
   issue is** or **Close the incident when the asset is**. The closes run after the fields of
   every duplicate are written, so a closed incident shows the status that closed it. The close
   note reads `Group-IB ASM reports the record as 'STATUS', so the incident was closed automatically.`;
   for a record that carries a close reason and no ASM status,
   `Group-IB ASM reports the record in a status the integration instance closes on, so the incident was closed automatically.`
5. Drops the incoming incident when at least one open duplicate was found.
6. With no open duplicate, checks the record's ASM status against a fixed list: `under review`,
   `solved`, `ignored` and `false positive` for an issue or a leak (ASM reports a solve made by a
   person or through the API as `Manually solved`, which counts as `solved`), `confirmed` and
   `false` for an asset. A record in one of these statuses whose incident is closed refreshes the
   newest closed incident and is dropped. The closed incidents are read a page of 200 at a time,
   newest first; the first one of the record's company is refreshed. Every ASM field is written
   there; the skip setting below does not apply. When a playbook writes such a status to ASM and the
   incident is closed, the record comes back with that status at the next full re-walk; this step
   keeps it from opening a new incident. A record in any status whose `GIB ASM Source Unchanged` is
   true is treated the same way: the integration fetched it again although its own data in ASM did
   not change, because an instance setting or an update of the pack changed what it carries, or ASM
   changed only the company's name, website or client, an asset's score or health, or the status or
   discovery source of the asset an issue or a leak sits on. So is a record whose
   `GIB ASM Outside Filters` is true: a full re-walk read it without the instance's filters on
   values that change, such as **Filter by Issue Severity**, and it no longer matches them.
7. Drops a record that carries a close reason and has no incident at all, so a record in a
   status the instance closes on opens no incident, and a record whose `GIB ASM Outside Filters`
   is true and has no incident at all, so a record the instance's filters leave out opens none.
8. Lets Cortex XSOAR create the incident for every other record. A record that is active again is
   kept, so a record that returns after a close with its data changed in ASM opens a new incident.
   With **Skip updated incidents (prevent duplicates)** off on the instance, every re-read of a
   record reaches the script, so an active record whose incident was closed by hand opens a new
   incident at its next re-read, not only when its data changed; close such a record through a
   status decision in ASM, or keep the setting on.

A failure of the script itself is written to the error log with its traceback, and the incoming
incident is kept, so a failure does not cost a record.

## Outside a pre-processing rule

The script works only as the script of a pre-processing rule. A rule runs before its incident is
created, so the script first looks up the ID of the incident it was given, when the incident carries
one. An incident that exists already was not passed by a rule: someone ran `!GIBASMIncidentUpdate`
in its War Room, or a playbook task did. The script then updates and closes nothing and answers
`GIBASMIncidentUpdate works only as the script of a pre-processing rule, on an incident that is not created yet. Incident ID already exists, so the script changed nothing.`
So a run by hand does not reach the other incidents of the record, which the script's role can
read and the analyst may not. When the search cannot tell whether the incident exists, the script
writes nothing either, and the error log has the failure.

## Inputs / Outputs

| Argument | Description |
| --- | --- |
| `skip_unchanged_updates` | Fallback for an incident that does not carry the instance setting. `true` leaves a duplicate untouched when every field step 3 copies already matches the incoming record, and writes only the fields that differ otherwise. Default `true`. A value that is not a boolean is ignored: the default applies and the debug log says so. |

The script is invoked by the pre-processing rule, which supplies the incoming incident through
`demisto.incident()` and passes no arguments. A pre-processing script reads no instance
parameter either, so the two settings it reads, and what the fetch found out about the record,
are written into the incident: the integration writes them into every fetched record and the
mapper puts them into incident fields.

| Incident field | Instance setting | Effect |
| --- | --- | --- |
| `GIB ASM Skip Unchanged Updates` | **Write only changed fields to an existing incident** | Decides step 3. A Cortex multi-select field the mapper fills with one value (External Category Name, External Severity, External Status, External System ID) comes back from `getIncidents` as a list; the comparison reads the list and the value as the same content, as it does a timestamp that lost its offset, a number stored as text or a multi-select reordered. A grid row without a value counts as no row. The `skip_unchanged_updates` argument applies only to an incident without this field. |
| `GIB ASM Close Reason` | **Close the incident when the issue is**, **Close the incident when the asset is** | Decides steps 4 and 7. |
| `GIB ASM Source Unchanged` | None; the fetch sets it to true only while **Skip updated incidents (prevent duplicates)** is on | Decides step 6 together with the ASM status. An incident without this field counts as changed in ASM. |
| `GIB ASM Outside Filters` | None; on Cortex XSOAR the full re-walk sets it to true only while **Skip updated incidents (prevent duplicates)** is on and **Incident delivery** updates incidents, for a record fetched before that the filters on values that change now leave out | Decides steps 6 and 7. An incident without this field counts as one the filters select. |

No outputs.

## Debug log

Every run that reads an incident writes the debug line `[GIB-ASM-dedup] gibasmid=ID`, which
names the ASM identifier the script read. A run that finds open duplicates ends with the debug
line `[GIB-ASM-dedup] updated N/M existing duplicates (K already up to date), closed C`. A run
that drops the record without an open duplicate ends with the reason it was dropped. Among the
other lines that can appear:

- `[GIB-ASM-dedup] gibasmid=ID has no incident the script can read; a new incident is created. ...`
  (info) - the record opens a new incident. When the record already has an open incident, or a
  closed one that step 6 would refresh, the script's Run as role cannot read it (see Permissions).
- `[GIB-ASM-dedup] incident ID already exists, so no rule ran the script; nothing is changed`
  (info) - the script was run on an incident that exists (see Outside a pre-processing rule).
- `[GIB-ASM-dedup] skip_unchanged_updates='VALUE' is not a boolean; the default (True) applies` -
  the argument was read for a record without the instance's stamp and could not be read as a
  boolean.
- `[GIB-ASM-dedup] getIncidents answered page=N without a result object; taken as no data` -
  a search page came back without the result object the script reads, and the search ends as
  if that page were empty.

## Permissions

Runs as DBotRole, and needs `getIncidents`, `setIncident` and `closeInvestigation`. Under Limited
User (DBotWeakRole) `getIncidents` does not return incidents that carry roles, so the records of
such incidents would open duplicates. The role serves the rule only: outside a rule the script
changes nothing. A Run as changed by hand must stay a role that can read every Group-IB ASM
incident; the connection test and `gibasm-check-preprocessing-rule` fail while the
script runs as Limited User. An update of the pack does not change the Run as of an installed
script: detach the script on the **Scripts** page, set **Run as** and save it (Cortex XSOAR 6
changes **Run as** without detaching), then check that the rule `GIB ASM Rule All Types` still names
it. A detached script gets no updates from the pack.
