# Group-IB ASM - Incident Postprocessing

The default playbook of the `GIB ASM Issue`, `GIB ASM Asset` and `GIB ASM Leak` incident types.
It starts on its own when an incident is created and asks nobody anything.

## What it does

1. Creates the incident's indicators with `GIBASMCreateIndicators`, from the data the
   integration instance wrote on the incident, and links them to it: a CVE indicator for each
   CVE ID of a vulnerability issue or a software asset, and a Domain indicator for a look-alike
   domain. Each has Group-IB Attack Surface Management as its source and carries the tags,
   description and indicator fields the instance gives it. The instance's **Create indicators**
   decides which types are created, **Look-alike domain verdict** the verdict of a look-alike
   domain, and **Relate indicators to affected assets** whether each indicator is related to the
   host or domain it concerns. The automation runs only when the incident holds indicator data
   in **GIB ASM Indicator Data**; an incident without any, such as every incident of an instance
   whose **Create indicators** is `None`, goes straight to step 2.
2. When `RunTriagePlaybook` is `true`, runs the playbook of the incident's type with its own
   inputs: `Group-IB ASM - Issue Triage`, `Group-IB ASM - New Asset Confirmation` or
   `Group-IB ASM - Leaked Credentials Response`. With the default `false` the incident waits for
   an analyst, who can run any of them on it.

## Inputs

| Input | Description |
| --- | --- |
| `RunTriagePlaybook` | Set to `true` to run the playbook of the incident's type after the indicators are created. Defaults to `false`. |

## Outputs

None. `GIBASMCreateIndicators` writes `GIBASM.Indicator` to the playbook's context.

## Dependencies

The `GIBASMCreateIndicators` automation and the three triage playbooks of this pack. It runs no
integration command, so it works without an enabled Group-IB ASM instance; the triage playbooks
need one.

## Notes for the SOC lead

- The triage playbooks write to Group-IB ASM: the issue triage sets `false positive` or `under
  review` and posts a comment on its own, and the asset and leak playbooks write the answer to their
  question. Each sets a status only over one ASM has not decided, as the fetch last wrote it into
  **GIB ASM Status**: the issue triage and the leak response over `detected`, the asset confirmation
  over `new`. An issue in any other status keeps it and goes to the analyst review; a leak keeps it
  and its incident is closed; an asset gets a manual task. Before setting `RunTriagePlaybook` to
  `true`, set their own inputs: `KnownExceptionAssets` and `EscalationOwner` of the issue triage,
  `SurfaceOwner` of the asset confirmation and `IdentityOwner` of the leak response. A playbook
  installed from the pack is locked for editing, apart from some input values: detach it before you
  change its tasks or the other inputs, this playbook included. A detached playbook gets no updates
  from the pack. A duplicate is a playbook of its own that nothing runs until you put it in the
  original's place: the incident types run this playbook, and this playbook runs the triage
  playbooks by name. Their questions wait in the work plan until an Ask-by method is set on the ask
  tasks.
- Every task continues on error, so an indicator that cannot be created does not stop the
  triage playbook.
- The playbook runs once for every new incident, so the first fetch of a large company starts
  as many playbook runs as it creates incidents. On an incident without indicator data, as with
  **Create indicators** set to `None`, it skips `GIBASMCreateIndicators` and, unless
  `RunTriagePlaybook` is `true`, ends at once. To lighten the load, set **Create indicators** to
  `None`, turn off **Run playbook automatically** on the incident types, or start with a shorter
  **Incidents first fetch** window.
- To run a playbook of your own instead of the pack's, detach this playbook and change the playbook
  task of that incident type in it, or make your playbook the default of the incident type and run
  this one from it.

## Playbook Image

---

![Group-IB ASM - Incident Postprocessing](../doc_files/Group-IB_ASM_-_Incident_Postprocessing.png)
