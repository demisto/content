# Group-IB ASM - New Asset Confirmation

Confirmation playbook for the `GIB ASM Asset` incident type.
`Group-IB ASM - Incident Postprocessing` runs it on a new asset incident when its
`RunTriagePlaybook` input is `true`; an analyst can also run it on the incident.

## What it does

1. Routes the asset by type. A look-alike domain (`typosq`), a domain someone else registered
   that resembles the organization's own, takes the look-alike branch below. Every other asset
   type goes on to the status check.
2. Checks that ASM still lists the asset as `new`. An asset already confirmed or excluded in ASM
   was decided there, so the playbook asks nothing and writes nothing over that decision; a
   confirmation would bring an excluded asset back into the license count. The incident stays
   open with the manual task *Decide on the asset: ASM no longer lists it as new*. The status
   checked is the incident's **GIB ASM Status**, as the fetch last wrote it. On a new incident it
   is the status ASM served a moment before; on an older one it can be behind ASM, so before
   running the playbook by hand, check the asset in the ASM portal.
3. Asks whether the asset belongs to the organization: `Confirm` or `Reject`. The incident
   layout carries the Group-IB attribution graph, which shows the path from a root indicator
   to this asset, and the registrant of a domain, unless the integration's **Mask registrant
   data** masks it with `Own domains`.
4. Checks the status again after the reply. The question can wait days for its reply, and where
   incidents are updated, as on Cortex XSOAR by default, a fetch brings a status set in ASM
   meanwhile into the incident, at the latest at the next full re-walk. A status other than `new`
   stops the write: the incident stays open with the manual task *Decide on the asset: its status
   changed in ASM before the reply*. A status set after the last fetch is not seen, and with one
   alert per record, as on Cortex XSIAM and Cortex Platform by default, the incident is not
   updated at all, so before answering a question that has waited, check the asset in the ASM
   portal.
5. Writes the decision back to Group-IB ASM (`gibasm-change-asset-status`, on the instance that
   fetched the incident), so the scanned scope follows the answer. The confirmation passes
   `acknowledge_license_impact=true`, which the command requires for `confirmed`: a `new` asset
   confirmed in a company that counts only its confirmed assets starts to count toward the
   license. The analyst answered that the asset belongs to the organization, and a confirmed
   asset of the organization's own is the license use the operator intends. The rejection
   (`false`) needs no acknowledgment. While `UseCompanyLists` is `true` (it is `false` by
   default) and the asset is a domain or an IP address, a status change ASM answers with "You
   don't have an access to this asset" is written through the company's lists instead, when ASM
   lists the asset's value under its ID: the asset's value goes to the confirmed domains or IPs
   after a confirmation, to the excluded ones after a rejection, ASM sets the status of the
   listed value's asset, and the value stays on the list. The row in `GIBASM.AssetStatusChange`
   then reads `written`, with the list named in its reason.
6. Checks that ASM took the status: the row `gibasm-change-asset-status` left for the asset and
   the status the playbook sent, in `GIBASM.AssetStatusChange`, has the outcome `written`. When
   ASM refused the write or the request failed, nothing is closed: the incident stays open with the manual task *Decide on
   the asset: ASM did not take the status*, and the War Room entry of the status task gives
   ASM's reason (the integration README's known limitations name one ASM gives for some assets).
7. Closes the incident: as `Resolved` after a confirmation, as `False Positive` after a
   rejection - the close reasons the pack gives an asset in status `confirmed` or `false`.

A reply outside `Confirm` and `Reject`, such as one sent through the API, closes nothing and
writes nothing to ASM. The incident stays open with the manual task *Decide on the asset: the
reply was neither Confirm nor Reject*: write the decision with `gibasm-change-asset-status`
(`confirmed` with `acknowledge_license_impact=true`, or `false`), close the incident with the
matching reason and complete the task.

### Look-alike domains

A look-alike domain is someone else's registration, so this branch writes nothing to
Group-IB ASM.

1. Creates the domain's Domain indicator with `GIBASMCreateIndicators`, linked to the incident
   and tagged `Group-IB ASM`, `Group-IB ASM look-alike domain` and `Group-IB ASM: COMPANY_NAME`,
   when the instance's **Create indicators** includes `Look-alike domain`. Its verdict is the one
   the instance's **Look-alike domain verdict** names, none by default. Under
   `Group-IB ASM - Incident Postprocessing` the indicator already exists, created by that
   playbook's first step; the automation runs again to refresh the context the next steps read,
   and updates the indicator in place.
2. Asks whether the domain is malicious: `Malicious` or `Not malicious`. The **Look-alike
   Domain** section on the **Group-IB ASM** tab shows what to judge it by: the HTTP status the
   domain answers with, where it redirects, its mail exchanger and the threats ASM reports. The
   question names the domain defanged, `examp1e[.]example` for `examp1e.example`, so a mail or
   chat message that carries it, once an Ask-by method is set, holds no live link to a domain
   that may be hostile; the incident fields keep the domain as ASM serves it.
3. On `Malicious`, sets the indicator's verdict to Malicious and closes the incident as
   `Resolved`. When the verdict cannot be set, nothing is closed: the incident stays open with
   the manual task *Decide on the look-alike domain: the verdict was not set*, and the War Room
   entry of the verdict task gives the reason. When no indicator was created, the incident is
   closed as `Resolved`, and the close note says that no verdict was set. On `Not malicious`,
   closes the incident as `Resolved` and changes no verdict: the domain is kept for monitoring.

A reply outside `Malicious` and `Not malicious` closes nothing and sets no verdict; the
incident stays open with the manual task *Decide on the look-alike domain: the reply was
neither Malicious nor Not malicious*.

The domain keeps its status in ASM, so where incidents are updated, as on Cortex XSOAR by
default, a later change of its record, such as a new HTTP status, redirect or mail exchanger,
opens a new incident. A change to an instance setting that changes what such a record carries,
such as **Create indicators**, refreshes the closed incident and opens no new one (see the
integration README).

With one alert per record, as on Cortex XSIAM and Cortex Platform by default, a later
change of the record reaches no alert. The integration's **Incident delivery** decides whether
incidents are updated or each record raises one alert (see fetch-incidents in the integration
README).

## Inputs

| Input | Description |
| --- | --- |
| `SurfaceOwner` | Cortex user who decides scope and whether a look-alike domain is malicious, named as the recipient of both questions. The ask tasks set no Ask-by method, so a question waits in the incident's work plan; to have it sent, add a method such as email on the tasks and set this input to the recipient's email address. |
| `UseCompanyLists` | With `true`, a decision ASM does not take as a status change, answering "You don't have an access to this asset", is written through the company's lists instead when the asset is a domain or an IP address that ASM lists under the asset's ID. A confirmed asset's value is added to the company's confirmed domains or IPs, a rejected one's to the excluded ones; ASM sets the status of the listed value's asset, and the value stays on the list. A value on the confirmed list can also become a starting point of ASM's discovery, so the subdomains and addresses found from it can join the company and count toward the license. With `false`, the default, the status change goes alone; an asset ASM refuses keeps its status, and its incident stays open with a manual task. |

## Outputs

| Context path | Description |
| --- | --- |
| `GIBASM.AssetStatusChange.status` | Status sent to Group-IB ASM (`confirmed` or `false`). |
| `GIBASM.AssetStatusChange.outcome` | `written` when ASM took the status; `refused` or `failed` otherwise, and the incident then stays open. |

## Dependencies

The `Group-IB Attack Surface Management` integration, for the incident fields the tasks read
and for `gibasm-change-asset-status`. The look-alike branch runs the pack's
`GIBASMCreateIndicators` automation and the built-in `setIndicator` on the Domain indicator it
created, and needs no other integration.

## Notes for the SOC lead

- Every ASM command is sent to the instance that fetched the incident (`using` is set to the
  incident's source instance), so a deployment with several ASM instances does not write an asset's status
  on an instance whose account cannot see the company.
- Ingesting `assets/updated` produces one incident per asset in status `new` (with the default
  **Close the incident when the asset is** selection; set it to `None` to open one for every
  asset). On a large attack surface the first read is a burst, which **Maximum incidents per
  fetch** spreads over several fetches; a narrow **Incidents first fetch** window shortens it.
- Look-alike domains arrive only when the instance's **Filter by Asset Type** names `typosq`.
  Select it together with the six inventory types: a selection replaces the default, and
  `typosq` alone fetches nothing else.
- Answer `Malicious` only for a look-alike domain that should be blocked: its indicator then
  gets the Malicious verdict, which a blocklist built from malicious indicators picks up. Any
  other answer leaves the verdict as it was created: with the default **Look-alike domain
  verdict** (`None`) the domain stays out of such a blocklist until a source or an analyst marks
  it malicious; with `Malicious` it is in the blocklist from the start.
- The two ask tasks set no Ask-by method, so their questions wait in the incident's work plan for
  whoever works the incident. With a method such as email set on them, a question goes to
  `SurfaceOwner` and is resent up to twice, a day apart, until someone answers; change the
  interval on the tasks.

## Playbook Image

---

![Group-IB ASM - New Asset Confirmation](../doc_files/Group-IB_ASM_-_New_Asset_Confirmation.png)
