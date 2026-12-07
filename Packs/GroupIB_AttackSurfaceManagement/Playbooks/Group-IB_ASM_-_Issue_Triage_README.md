# Group-IB ASM - Issue Triage

Triage playbook for the `GIB ASM Issue` incident type. `Group-IB ASM - Incident Postprocessing`
runs it on a new issue incident when its `RunTriagePlaybook` input is `true`; an analyst can also
run it on the incident.

## What it does

1. Extracts the identifiers (`gibasm-extract-issue-iocs`) on the issue's attribution path -
   IPs, domains and certificates - into context for the analyst. No indicator is created from
   them.
2. Enriches the CVE indicators. When **GIB ASM CVE** names CVE IDs - a vulnerability issue, with
   `CVE` selected in the instance's **Create indicators** - the content sub-playbook `CVE
   Enrichment - Generic v2` runs on them. An ASM record carries no vulnerability text, so IBM
   X-Force Exchange, when it is enabled on the tenant, is what fills the CVE indicator's **CVE
   Description** and published date, and puts the `CVE` object into context for the analyst.
   VulnDB, which the sub-playbook also queries, fills only `VulnDB` in context and leaves the
   indicator as it is. Without a CVE source nothing is enriched and the triage goes on; the task
   continues on error.
3. Checks the accepted-exception list. If the affected asset is one the SOC has already
   accepted, `AutoCloseExceptions` is `true` (the default) and ASM reports the issue as
   `detected`, the issue is set to `false positive` in Group-IB ASM and, once ASM has taken the
   status, the incident is closed as False Positive, the close reason the pack gives that ASM
   status. When ASM refuses the status write or the request fails, nothing is closed: the
   incident stays open with the manual task *Decide on the issue: ASM did not take the status*,
   and the War Room entry of the status task gives ASM's reason.
4. Escalates by severity. An issue that ASM reports as `detected` and whose incident severity
   is at or above `EscalationSeverity`, High (3) by default, starts the incident's
   **Remediation SLA** timer, with the deadline `RemediationSLAMinutes` sets or, without it,
   the SLA of the Remediation SLA field (7200 minutes, five days, unless your tenant changed
   it). It gets the `EscalationOwner` assigned when that input is set, and is moved to
   `under review` in ASM so an ASM-side reviewer does not duplicate the work.

   The status compared is the incident's **GIB ASM Status**, as the fetch last wrote it. On a new
   incident it is the status ASM served a moment before. Where incidents are updated, as on Cortex
   XSOAR by default, a status changed in ASM later reaches the incident when the fetch reads the
   record again: at the latest at the next full re-walk (**Full re-walk interval (hours)**, 24 by
   default), or, with that setting at 0, only when ASM detects the issue again, since a status
   change alone does not move the record in the feed. A status that **Filter by Issue Status** and
   **Close the incident when the issue is** both leave out never reaches the incident: while the
   filter is set, the fetch asks ASM only for the statuses those two settings name. With one alert
   per record, the default on Cortex XSIAM and Cortex Platform, a status changed in ASM does not
   reach the incident after it is created. Before running the playbook by hand on an incident that
   is not new, check the issue's status in the ASM portal: ASM offers no read of one issue by its ID
   that the playbook could make first.

   Steps 3 and 4 write only over `detected`, compared in any letter case. An issue whose **GIB ASM
   Status** is under review, solved, ignored or a false positive is already being worked on or
   decided in ASM: it skips both, whatever its asset and severity, and goes on to step 5 with its
   ASM status unchanged. That covers an instance whose **Close the incident when the issue is**
   selection leaves those statuses out, so that their issues open incidents, and an analyst who runs
   the playbook on an incident whose issue has moved on in ASM, once a fetch has brought that status
   into the incident.
5. Writes the incident ID back to ASM as the comment `Tracked in Cortex incident #ID`
   (`Tracked in Cortex alert #ID` on Cortex XSIAM and Cortex Platform), for two-way
   traceability.
6. Hands over to an analyst for the remediation decision. The analyst sets the matching status
   in ASM - `false positive` when the finding is wrong, `under review` when remediation is
   requested - and closes the incident. `ignored` is for accepting the risk only: ASM then also
   cancels later checks relating to the asset, not only the check behind the issue.

## Inputs

| Input | Description |
| --- | --- |
| `KnownExceptionAssets` | Comma-separated assets already accepted as exceptions. While `AutoCloseExceptions` is `true`, a matching issue that ASM reports as `detected` is set to `false positive` in ASM and its incident is closed. |
| `AutoCloseExceptions` | Set to `false` to run exception incidents through the normal triage: nothing is set to `false positive` or closed automatically, and an exception that ASM reports as `detected` and whose severity reaches `EscalationSeverity` is escalated and set to `under review` in ASM. |
| `EscalationSeverity` | Incident severity at or above which an issue that ASM reports as `detected` is escalated: its **Remediation SLA** starts, `EscalationOwner` is assigned and the issue moves to `under review` in ASM. Defaults to `3` (High); `4` escalates critical issues only, `2` medium ones as well, and `5` none. Do not leave it empty, which leaves the severity comparison without a threshold. |
| `EscalationOwner` | Cortex user assigned to escalated issues. Leave empty to keep the owner that queue routing gave the incident. |
| `RemediationSLAMinutes` | Minutes from the escalation of an issue to its remediation deadline, set on the incident's **Remediation SLA**. Leave empty to keep the SLA of the Remediation SLA field. |

## Outputs

| Context path | Description |
| --- | --- |
| `GIBASM.IssueIOC.ips` / `.domains` / `.certificates` | Identifiers extracted from the attribution path. |
| `GIBASM.IssueIOC.found` | Whether the issue was found in the window the extraction searched. |
| `GIBASM.IssueStatusChange.status` | Status sent to Group-IB ASM, when the playbook changed it. |
| `GIBASM.IssueStatusChange.outcome` | `written` when ASM took the status; `refused` or `failed` otherwise, and an accepted exception then stays open. |
| `GIBASM.IssueComment.issue_id` | Issue the Cortex incident reference was written to. |
| `CVE.ID` / `.CVSS` / `.Description` / `.Published` | The issue's CVEs as the CVE source returned them, when one is enabled. |

## Dependencies

The `Group-IB Attack Surface Management` integration and the `CVE Enrichment - Generic v2`
sub-playbook of the Common Playbooks pack, which every Cortex XSOAR tenant has. A CVE source is
optional: the sub-playbook enriches the CVE indicators through IBM X-Force Exchange, and without a
CVE source they carry no **CVE Description**; VulnDB, which it also queries, fills only `VulnDB` in
context. The **Remediation SLA** field is a standard Cortex field that every incident type has.

## Notes for the SOC lead

- Every ASM-facing task continues on error, and so does the CVE enrichment: a tenant without a
  CVE source, or one whose source fails, still gets the exception check, the escalation and the
  write-back.
- Every ASM command is sent to the instance that fetched the incident (`using` is set to the
  incident's source instance), so a deployment with several ASM instances does not run a
  status change on an instance whose account cannot see the company.
- Three tasks write to ASM: *Mark the issue as a false positive in ASM*, *Move the ASM issue
  to under review* and *Write the Cortex incident reference back to ASM*. The first two run
  only on an issue that ASM reports as `detected`; the third posts a comment and changes no
  status. Disable them if Cortex must not change ASM.
- Where incidents are updated, as on Cortex XSOAR by default, ASM's status decides what
  happens when the issue's record comes back after the incident was closed. An issue in
  `false positive`, `ignored`, `solved` or `under review` refreshes the closed incident. An
  issue still `detected` in ASM, because the incident was closed without a status write, opens
  a new incident when it changes in ASM; when only an instance setting changed what it carries,
  it refreshes the closed incident. With one alert per record, as on Cortex XSIAM and the Cortex
  platform by default, a later change of the record reaches no alert. The integration's
  **Incident delivery** decides whether incidents are updated or each record raises one alert
  (see fetch-incidents in the integration README).
- The playbook does not start on its own. Set the `RunTriagePlaybook` input of
  `Group-IB ASM - Incident Postprocessing` to `true` once the exception list reflects your
  environment; it then runs this playbook on every new issue incident. The type also carries a
  3-day SLA with a 1-day reminder, separate from the Remediation SLA.

## Playbook Image

---

![Group-IB ASM - Issue Triage](../doc_files/Group-IB_ASM_-_Issue_Triage.png)
