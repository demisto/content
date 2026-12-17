# Group-IB Attack Surface Management

This pack connects Group-IB Attack Surface Management (ASM) to Cortex XSOAR. ASM discovers the
internet-facing assets of an organization, attributes them to it, and raises an issue when one of
them is exposed or vulnerable.

The pack opens an incident for each issue, asset or leak that still needs a decision. The incident
carries a plain-text summary as its details, the standard Cortex fields such as Asset Name, Domain
Name, CVE ID and External Status, searchable labels, the attribution graph that shows why the asset
belongs to the organization, and the fields of the ASM record on tabs of their own.

CVE IDs and look-alike domains become indicators with their Group-IB attributes. The triage
playbooks write the decisions taken in Cortex back to ASM; a look-alike domain is someone else's
registration, so that decision stays in Cortex.

The pack's dashboard shows the ASM security score, which covers the whole attack surface whether
ingested or not, beside the open issue, asset and leak incidents.

## What does this pack do?

### Integration

`Group-IB Attack Surface Management`. Fetches the `issues/updated`, `assets/updated` and
`leaks/updated` collections for the companies specified in **Company IDs** or, with **Fetch every available
company**, for every active company the account can reach. Each company and collection keeps its own
fetch state and deduplication cache; **Maximum incidents per fetch** caps them together. Commands
cover issue triage, asset scope management, leaks, companies, clients, users, dashboard scores and
reports.

### Playbooks

- `Group-IB ASM - Incident Postprocessing`, the default playbook of the three incident types, which
  starts on every new incident: it creates the incident's indicators and, when its
  `RunTriagePlaybook` input is `true`, runs the playbook of the incident's type.
- `Group-IB ASM - Issue Triage`, `Group-IB ASM - New Asset Confirmation` and
  `Group-IB ASM - Leaked Credentials Response` are those playbooks, one per incident type, run by
  that input or by an analyst. The issue playbook enriches the issue's CVE indicators through the
  content sub-playbook `CVE Enrichment - Generic v2`, since an ASM record carries no vulnerability
  text. The asset playbook asks the surface owner whether a look-alike domain is malicious and sets
  its indicator's verdict to Malicious when the owner confirms it; otherwise the indicator keeps the
  verdict **Look-alike domain verdict** gives it, none by default.
- `Group-IB ASM - Refresh Security Scores`, on Cortex XSOAR, runs from a recurring job you create
  and keeps the scores of the `GIB ASM Security Score` widget current outside the dashboard.

For more information, visit the
[Cortex XSOAR Developer Docs](https://xsoar.pan.dev/docs/reference/playbooks/group-ib-asm---incident-postprocessing).

### Dashboard

`GIB ASM Overview`, on Cortex XSOAR, with its widgets. The score, the count widgets, the action
table, the findings-by-company chart and the fetch state ignore the dashboard date range; the other
charts count the incidents created inside it.

| Widget | Shows |
| --- | --- |
| `GIB ASM Security Score` | The ASM security score, 0 to 10, with its trend, its change and when ASM gave it: one large figure for a single company, otherwise a table of up to ten active companies, the first ten by name, worst first. A render asks ASM for a company once its last request is older than the widget's `max_age`, an hour by default. It asks sooner when that request failed and the render can wait at least twice as long as that request did and at least a minute longer. In between it shows the last score ASM gave. Where ASM takes longer than a render can wait, a job that runs `Group-IB ASM - Refresh Security Scores` keeps the scores current (`GIBASMDashboardWidget`) |
| `GIB ASM Open Issues` | Open issue incidents |
| `GIB ASM Critical and High Open Issues` | Open issue incidents of severity Critical or High |
| `GIB ASM Overdue Issues and Leaks` | Open issue and leak incidents past the due date the type's SLA sets: three days for an issue, two for a leak |
| `GIB ASM Assets Pending Confirmation` | Open asset incidents in ASM status `new`, without look-alike domains |
| `GIB ASM Look-alike Domains Pending` | Open look-alike domain incidents (asset type `typosq`) |
| `GIB ASM Open Leaks` | Open leak incidents and open issue incidents of the Leaked Credentials category, the incidents leaked credentials open on an instance that fetches `issues/updated` |
| `GIB ASM Issues Needing Action` | The ten open issues to act on first: highest severity, then longest since detection, with asset, category, company, due date and owner |
| `GIB ASM Issues by Severity` | Open issue incidents by severity |
| `GIB ASM New Issues per Day` | Issue incidents by the day ASM detected them, one line per severity |
| `GIB ASM Issues by Category` | Open issue incidents by ASM category |
| `GIB ASM Top Affected Assets` | The ten assets with the most open issue incidents |
| `GIB ASM Surface by Asset Type` | Asset incidents by asset type, without look-alike domains |
| `GIB ASM Leaks by Type` | Open leak incidents and Leaked Credentials issue incidents by leak source type |
| `GIB ASM Open Findings by Company` | Open issue and leak incidents by company, each bar stacked by severity; the ten companies with the most open findings |
| `GIB ASM Closed by Reason` | Closed issue, asset and leak incidents by close reason: Resolved, False Positive, Other, or one an analyst chose |
| `GIB ASM Fetch State` | The fetch of each enabled instance: when it last fetched and, per company and collection, how far it has read, the walk in progress, the last read and why it failed, failed reads first; it also says when and why the last fetch failed as a whole |

### Scripts

| Script | What it does |
| --- | --- |
| `GIBASMCreateIndicators` | Creates the incident's indicators with their attributes and links them to it |
| `GIBASMDashboardWidget` | Security score of up to ten active companies, or of the one specified by `company_id`, and its change, from the ASM dashboard-scores endpoint |
| `GIBASMFetchStateWidget` | Where the fetch of each instance stands, per company and collection |
| `GIBASMIncidentUpdate` | Updates the existing incident when a record arrives again |
| `GIBASMLeaksSummary` | The summary section of the issue layout's **Leaks & Darkweb** tab |

### Pre-processing rule

`GIB ASM Rule All Types`, which runs `GIBASMIncidentUpdate`.

### Incident types and layouts

**Incident types, fields, layouts, layout rules, classifier and mapper** for issues, assets and
leaks. Each layout has the tabs of the other Group-IB packs: **Incident Info** with the platform's
standard blocks and the standard Cortex fields the mapper fills, and **Group-IB ASM** with the
fields of the ASM record.

The issue layout shows the details that depend on the issue type, such as the CVE of a vulnerability
and the score ASM gives the finding, and an excerpt of each darkweb post that names the asset.

Its third tab, **Leaks & Darkweb**, holds the leaked-credential fields, the Leaked Records grid and
the Darkweb Mentions grid, which the integration fills for the Leaked Credentials and Darkweb
mentions issues only; the tab opens with a summary section rendered by `GIBASMLeaksSummary`, which
digests those fields (never a password or a post's text) and, for an issue of any other category,
says that the tab does not apply to it.

Issue incidents are due three days after creation and leak incidents two days after, with a reminder
a day before; the server shows the remaining time and the **GIB ASM Overdue Issues and Leaks**
widget counts the open ones past due. Asset incidents have no due date: confirming an asset is not
time-critical.

| Incident type | Layout on Cortex XSOAR | Layout on Cortex XSIAM and Cortex Platform | Layout rule |
| --- | --- | --- | --- |
| `GIB ASM Issue` | `GIB ASM Issue Layout` | `GIB ASM Issue Alert Layout` | `GIB ASM Issue Layout Rule` |
| `GIB ASM Asset` | `GIB ASM Asset Layout` | `GIB ASM Asset Alert Layout` | `GIB ASM Asset Layout Rule` |
| `GIB ASM Leak` | `GIB ASM Leak Layout` | `GIB ASM Leak Alert Layout` | `GIB ASM Leak Layout Rule` |

On Cortex XSIAM and Cortex Platform the layout rule of each type shows its alerts in the alert
layout, which holds the same fields without the blocks those platforms do not offer: Evidence, Team
Members, Child Incidents and Linked Incidents on the first tab, there named **Alert Info**, and the
**Evidence Board** and **Related Incidents** tabs.

### Indicators

A CVE indicator for each CVE ID of a vulnerability issue or a software asset, and a Domain indicator
for each look-alike domain, linked to the incident, with Group-IB Attack Surface Management as their
source. A CVE takes no verdict; a look-alike domain takes the one the integration's **Look-alike
domain verdict** names, none by default.

Nothing from the organization's own attack surface becomes an indicator unless **Relate indicators
to affected assets** is on.

Look-alike domain indicators are for monitoring and correlation, not for blocking: block a
look-alike only after confirming that it is malicious.

The pack fills no **CVE Description**, CVSS or published date of a CVE indicator; they are left to a
CVE source enabled on the tenant. `Group-IB ASM - Issue Triage` fills **CVE Description** and the
published date for the CVEs of the issue it runs on through IBM X-Force Exchange, and no pack
playbook enriches the CVEs of a software asset (see Indicators in the integration README).

## Getting started

1. Generate an API key in the ASM portal under **Help > API** with an Admin account and configure
   the integration instance with your login and that key.
2. Run `!gibasm-list-companies` and put the company ID into the instance's **Company IDs**
   parameter.
3. Keep the pre-selected **Classifier** `Group-IB Attack Surface Management (classifier)` and
   **Mapper (incoming)** `Group-IB Attack Surface Management (mapper)`. An instance created through
   the API has to name both explicitly.
4. Choose the collections to fetch. Start with `issues/updated`.
   - Add `assets/updated` once the issue volume is understood: a first fetch of a large attack
     surface produces one incident per asset in status `new` (with the default **Close the incident
     when the asset is** selection; set it to `None` to open one for every asset).
   - `leaks/updated` serves the same records as the Leaked Credentials issues, so it suits a
     credential-only instance.
   - On an instance that fetches `issues/updated` only, leaked credentials arrive as
     `GIB ASM Issue`; to run `Group-IB ASM - Leaked Credentials Response` on them, call it from a
     triage branch on **GIB ASM Category** = `Leaked Credentials`, or run a second instance with
     `leaks/updated` and restrict **Filter by Issue Category** on the first instance to the
     categories other than Leaked Credentials.
5. Check the pre-processing rule. An installation or update of the pack can leave
   `GIB ASM Rule All Types` without its script; the rule then drops nothing, and a record fetched
   again opens a second incident.
   - After every installation or update, press **Test** on an instance that fetches incidents:
     it fails while the rule has no script and says how to select it. The integration only reads
     the rule; with **Pre-processing rule script** at `Fill in`, the test selects
     `GIBASMIncidentUpdate` in the rule for you.
   - To select the script, open the rule under **Pre-Process Rules**, select
     `GIBASMIncidentUpdate` and save it.
   - A fetch checks the rule on every run: it stops with an error while the rule has no script,
     and, where it cannot read the rules itself, until `!gibasm-check-preprocessing-rule`, run in
     the War Room on the instance, has checked the rule under the installed version of the pack.
   - `GIBASMIncidentUpdate` runs as DBotRole: under Limited User it does not see incidents that
     carry roles, and their records open duplicates. Keep a **Run as** role that can read every Group-IB ASM
     incident; the test fails while it is Limited User.
   - The integration README (Pre-Processing Rule) explains the other outcomes.
6. Every new incident runs `Group-IB ASM - Incident Postprocessing`, which creates its indicators.
   That is one playbook run per new incident, so the first fetch of a large company starts as many
   runs as it creates incidents.
   - On an incident without indicator data, as with **Create indicators** set to `None`, the
     playbook skips the indicator script and, unless `RunTriagePlaybook` is `true`, ends at once.
   - To lighten the load, set **Create indicators** to `None`, turn off **Run playbook
     automatically** on the incident types, or start with a shorter **Incidents first fetch**
     window.
   - To have the playbook also run the playbook of the incident's type, set its `RunTriagePlaybook`
     input to `true` once the triage playbook's exception list matches your environment and the
     playbooks' questions reach the right people.

## Fitting it to your environment

The integration README lists every setting with its default, and its *Fitting the pack to your
environment* table names the setting behind each common goal.

Three settings decide most of what reaches the incident list:

- **Full re-walk interval (hours)** sets how soon a decision made in ASM reaches and closes the open
  incident (about once a day by default);
- **Close the incident when the issue is** and **Close the incident when the asset is** set which
  ASM statuses close an incident and never open one.

## Cortex XSIAM and Cortex Platform

The pre-processing rule and the dashboard install on Cortex XSOAR only, and the alert layouts and
layout rules on Cortex XSIAM and Cortex Platform only.

On Cortex XSIAM and Cortex Platform each record raises one alert by default: a later change in
ASM, or to **Create indicators**, does not reach an alert already raised, and no alert is closed
from ASM. **Incident delivery** changes this; the integration README describes each mode and the
**Deduplication lookback (days)** it needs.

There the postprocessing playbook is listed as `Group-IB ASM - Alert Postprocessing`, and the
playbooks' task names and descriptions say alert where they say incident on Cortex XSOAR.

## Notes

### Writes to Group-IB ASM

- Nothing is written to Group-IB ASM except by the `gibasm-*` write commands, run by hand or by the
  pack's playbooks.
- Commands that affect license quota require `acknowledge_license_impact=true`, and so do
  `gibasm-add-assets` when it confirms a domain or address, `gibasm-remove-assets` when it takes one
  off the excluded list and `gibasm-change-asset-status` when it sets `new` or `confirmed`, since
  each can then bring an asset into the license count. The `Group-IB ASM - New Asset Confirmation`
  playbook passes the acknowledgment when the analyst confirms an asset as the organization's own.
- Where ASM refuses the status change of a domain or an IP address with "You don't have an access to
  this asset", that playbook adds the value to the company's confirmed or excluded list instead when
  its `UseCompanyLists` input is `true` (it is `false` by default) and ASM lists the value under the
  asset's ID; the value stays on the list. A value on the confirmed list can also become a starting
  point of ASM's discovery, so the subdomains and addresses found from it can join the company and
  count toward the license.
- The create commands and `gibasm-add-issue-comment` are not sent again after a server error, a
  timeout, a dropped connection or an unreadable answer: ASM may already have applied them, so check
  the ASM portal before running the command again.

### What is copied into Cortex

- **Leaked credential rows** decides how much of a leak's credential rows is copied into Cortex:
  - `signature`, the default, keeps the logins and replaces each password with a signature of its
    length and the number of its masked characters;
  - `full` copies the passwords as ASM serves them, and ASM's masking leaves some characters visible
    on part of the records;
  - `redacted` drops the login and the password;
  - `omit` keeps only the count.
- **Maximum credential rows per record** copies the first 1000 rows of a leak by default, or every
  row with `0`; the count, the accounts and the domains cover every row.
- **Mask registrant data** decides which registrant data reads `[masked]` in Cortex; by default it
  is the registrant of a look-alike domain, which can name a person (see Registrant data in the
  integration README).
- **Mask account contacts**, on by default, writes `[masked]` for the account manager's email that
  the partner and client commands return, and for the operator's login and the sign-in addresses
  that the user-log command returns; turned off, they are copied into Cortex as ASM serves them.

### Library

The integration runs on the `ciaops` library, version 3.2.1, from the `demisto/vendors-sdk` image.
