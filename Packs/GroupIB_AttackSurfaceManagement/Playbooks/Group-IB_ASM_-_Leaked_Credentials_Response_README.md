# Group-IB ASM - Leaked Credentials Response

Response playbook for the `GIB ASM Leak` incident type. The reset request comes first; the
hunt and the escalation decision run after it. `Group-IB ASM - Incident Postprocessing` runs it
on a new leak incident when its `RunTriagePlaybook` input is `true`; an analyst can also run it
on the incident.

## What it does

1. Checks whether the accounts reached Cortex at all. `GIB ASM Leak Accounts` is empty when the
   integration's **Leaked credential rows** setting withheld the credential rows (`redacted` or
   `omit`), or the record carried none, and the reset then has to start from the ASM portal.
   `GIB ASM Evidence`, filled while **Include raw evidence in incidents** is on, shows which: its
   `body.leaks` lists the rows the settings let through, the first **Maximum credential rows per
   record** of them (every row at `0`), without their logins under `redacted` and none under `omit`;
   under `signature` or `full`, no rows there means the record carried none. On that branch a manual
   task sends the analyst to the leak in the portal (the `GIB ASM Portal Link` field), and the reset
   question points there instead of naming the accounts. It takes the same two answers as step 2.
2. Asks for the reset of the leaked accounts and lists them in the question. Answering
   `Not our accounts` takes the incident to a false-positive close: an account the
   organization does not own is an attribution error. A reply outside the two options closes
   nothing and writes nothing to ASM: the incident stays open with a manual task for the
   analyst (see the notes).
3. Hunts for authentication that used the leaked accounts since the leak was first seen,
   including authentication to the hosts in `GIB ASM Leak Domains`. A reset stops further use
   of the credentials; the hunt shows whether they were already used.
4. Escalates to the security lead when the incident severity is at or above `EscalationSeverity`, or
   when the source that exposed the credentials is one `EscalationSources` names: by default
   credentials from a phishing or malware attack (**GIB ASM Type**) and the stealer-log leak types
   (**GIB ASM Leak Type**). Credentials taken by phishing, malware or a stealer are an active theft
   whatever their severity; those only from a massive leak or a combolist are escalated by severity
   alone. The hunt result is what the security lead needs to decide whether this becomes an IR case.
5. Writes the outcome back to Group-IB ASM - `solved` after the reset, `false positive` for
   accounts the organization does not own - on the instance that fetched the incident, and
   closes the incident as `Resolved` or as `False Positive`. Where incidents are updated, as on
   Cortex XSOAR by default, a later change of the record then refreshes the closed incident
   instead of opening a new one. The playbook writes only over a leak that ASM reports as
   `detected`: a leak under review, solved, ignored or a false positive was decided in ASM and
   keeps its status there, and its incident is closed all the same. The status compared is the
   incident's **GIB ASM Status**, as the fetch last wrote it; on an incident that is not new it
   can be behind ASM, so before running the playbook by hand, check the leak in the ASM portal.
   When ASM refuses the status write or the request fails, nothing is closed: the incident
   stays open with the manual task *Decide on the leak: ASM did not take the status*, and the
   War Room entry of the status task gives ASM's reason. With `WriteBackStatus` set to `false`
   the incident is closed without a write; the leak then keeps its status in ASM, and a later
   change of a `detected` leak opens a new incident.

With one alert per record, as on Cortex XSIAM and Cortex Platform by default, a later
change of the record reaches no alert. The integration's **Incident delivery** decides whether
incidents are updated or each record raises one alert (see fetch-incidents in the integration
README).

## Inputs

| Input | Description |
| --- | --- |
| `IdentityOwner` | Cortex user who can force a password reset, named as the recipient of the reset question. The ask tasks set no Ask-by method, so the question waits in the incident's work plan; to have it sent, add a method such as email on the tasks and set this input to the recipient's email address. |
| `EscalationSeverity` | Incident severity at or above which the leak is escalated. Defaults to `3` (High). A leak whose exposure source `EscalationSources` names is escalated whatever its severity. Do not leave it empty, which leaves the severity comparison without a threshold; to escalate by exposure source alone, set it to `5`, above Critical (`4`). |
| `EscalationSources` | Comma-separated exposure sources that escalate the leak whatever its severity, each written as ASM writes it: a source class as **GIB ASM Type** holds it, or a leak type **GIB ASM Leak Type** lists. An entry matches a whole value only, exactly and in the same letter case (`Stealer logs cloud`, not `stealer logs cloud` or `Stealer logs`); spaces around the commas are ignored. Defaults to `Credentials from phishing or malware attack, Stealer logs cloud, TG Bot (Stealer logs), TG Leaks (Stealer logs)`. A leak type ASM adds later escalates once it is added here. Leave empty to escalate by severity alone. |
| `WriteBackStatus` | Set to `false` to leave the leak's status in Group-IB ASM unchanged. With `true`, the default, the playbook writes the outcome over a `detected` leak only. |

## Outputs

| Context path | Description |
| --- | --- |
| `GIBASM.IssueStatusChange.status` | Status sent to Group-IB ASM, when the playbook wrote one. |
| `GIBASM.IssueStatusChange.outcome` | `written` when ASM took the status; `refused` or `failed` otherwise, and the incident then stays open. |

## Dependencies

The `Group-IB Attack Surface Management` integration, for the incident fields the tasks read
and for `gibasm-change-issue-status`.
Steps 3 and 4 are manual tasks, so no SIEM or identity integration is required: they describe
the work, because the log source that holds the answer differs per deployment.

## Notes for the SOC lead

- Every ASM command is sent to the instance that fetched the incident (`using` is set to the
  incident's source instance), so a deployment with several ASM instances does not write a leak's status
  on an instance whose account cannot see the company.
- A leak is a Leaked Credentials issue in ASM under the same ID, so the write goes through
  `gibasm-change-issue-status`. A `solved` or `false positive` leak no longer counts toward
  ASM's category scores, which count issues in `detected` and `under review` only; set
  `WriteBackStatus` to `false` where ASM must keep the status its scanning set.
- The write records your response in ASM; it does not remove the record from the dataset that
  leaked it. A new exposure of the same accounts arrives as a new ASM issue and opens a new
  incident.
- `omit` and `redacted` keep leaked credentials out of the Cortex incident store, which some
  organizations require, and make every leak's reset question point at the ASM portal instead
  of naming the accounts. If your SOC is the intended consumer of these accounts, set
  **Leaked credential rows** to `signature` or `full` and the question names them.
- The two ask tasks set no Ask-by method, so their question waits in the incident's work plan for
  whoever works the incident. With a method such as email set on them, the question goes to
  `IdentityOwner` and is resent up to twice, six hours apart, until someone answers; change the
  interval on the tasks.
- A reply outside `Reset done` and `Not our accounts`, such as one sent through the API, closes
  nothing and writes nothing to ASM. The incident stays open with the manual task *Decide on
  the reset: the reply was neither Reset done nor Not our accounts*: find out whether the
  accounts were reset and whether they are the organization's, write the outcome with
  `gibasm-change-issue-status`, close the incident with the matching reason and complete the
  task.
- The playbook assumes the identity owner can reset accounts across the systems the leak
  names. Where an account belongs to a customer, replace the reset questions of steps 1 and 2
  with your notification process before `RunTriagePlaybook` starts the playbook on every leak.
- On an instance that fetches `issues/updated` only, leaked credentials arrive as
  `GIB ASM Issue`, and `RunTriagePlaybook` runs the issue triage playbook on them, not this one.
  Call it from a triage branch on **GIB ASM Category** = `Leaked Credentials`, or run a second
  instance with `leaks/updated` and set **Filter by Issue Category** on the first instance to
  every category except Leaked Credentials.

## Playbook Image

---

![Group-IB ASM - Leaked Credentials Response](../doc_files/Group-IB_ASM_-_Leaked_Credentials_Response.png)
