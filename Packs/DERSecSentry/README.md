DERSec Sentry is an intrusion detection system for distributed energy resources (DER): solar inverters, battery storage, EV chargers, and the plant controllers and gateways that manage them. It inspects the operational protocols these sites run (SunSpec Modbus, IEEE 2030.5, OCPP, DNP3, IEC 61850, OPC UA, and others) and raises alerts on malicious or unsafe commands, policy violations, and known threats.

This pack brings DERSec Sentry detections into Cortex XSIAM and XSOAR so that the SOC can triage, correlate and respond to DER threats next to its firewall, endpoint and identity data.

## What does this pack do?

- Reads DERSec Sentry detections, sites, devices and CVE findings with the **DERSec Sentry** integration, using your organization's own access token or OAuth 2.0 client credentials. It fetches each detection as a **DERSec Sentry Alert** issue (an incident in Cortex XSOAR), and in Cortex XSIAM can also store detections as events for XQL search.
- Adds the **DERSec Sentry Alert** issue type, with custom fields for the site, Sentry node, device, protocol, rule and network addresses, and a layout that shows them.
- Includes a classifier and an incoming mapper that map DERSec Sentry OCSF findings to the **DERSec Sentry Alert** type and its fields.
- Summarizes the Sentry context of each issue into the War Room, raises the issue to High when its source address has sent unsafe commands to several DER devices within an hour, and runs the response on High and Critical issues (**DERSec Sentry - Triage**).
- Responds to High and Critical issues (**DERSec Sentry - High Severity Response**): enriches the source address, opens a ticket for OT on-call, and blocks the source address at the site firewall after approval.

## How detections reach Cortex

Choose one way to create issues. Using both creates two issues for each detection.

### Recommended: issues fetched by the DERSec Sentry integration

Configure an instance of the **DERSec Sentry** integration with the API base URL and an access token, or an OAuth 2.0 client ID and secret, and select **Fetch incidents**. Each detection at or above the minimum severity becomes a **DERSec Sentry Alert** issue. The classifier and mapper fill the pack's fields, and the type's layout and **DERSec Sentry - Triage** playbook apply. The integration's commands list alerts, OCSF findings, sites, devices and CVE findings. All commands are read-only. See the integration's README for its parameters and commands.

### Alternative: issues created by the DERSec Sentry

On the Sentry's **Integrations** page, add a **Palo Alto Networks Cortex XSIAM** connector with the tenant API FQDN, the API key ID, the API key and its type (**Advanced** or **Standard**). The Sentry creates one issue of type **DERSec Sentry Alert** for each alert through `POST /public_api/v1/issue`, with the alert time, severity, MITRE ATT&CK technique, source and target addresses, target port, protocol and Sentry node. Context with no standard issue field is appended to the description as `key=value` pairs, for example `[sentry alert id=4711; site=Plant 7; device type=PV Inverter]`. The Sentry can also set the pack's custom fields directly in the request's `custom_fields` object, keyed by the field CLI names (for example `dersecsentrysite`). For issues that arrive without them, the **DERSecSentryContext** script copies the description values into the custom fields. The custom field values show on the issue, in its layout and to playbooks (for example `${issue.dersecsentrysite}`). Cortex XSIAM shows the source address of these issues in the **Local IP** field and the target address in the **Remote IP** field.

The API key needs a role with **Cases & Issues** set to **View/Edit**. Cortex XSIAM requires **Scripts** and **Playbooks** to be **Enabled** before **Cases & Issues** can be set.

### Optional: the detection log in Cortex XSIAM

To search every detection with XQL, also store detections in the `dersec_sentry_raw` dataset. Fill it in one of two ways, not both, or each detection is stored twice:

- In the integration instance, select **Fetch events**. The event fetch and the issue fetch keep separate positions, so both can be enabled.
- Or send detections from the Sentry to an HTTP Log Collector:
  1. In Cortex XSIAM, go to **Settings** > **Data Sources & Integrations**, click **+ Add New**, search for **HTTP**, and add the custom HTTP based collector.
  2. Set **Compression** to **Uncompressed**, **Log Format** to **JSON**, **Vendor** to `dersec` and **Product** to `sentry`. Leave **Multiline Parsing Regex** empty.
  3. Click **Save & Generate Token** and copy the token, which is shown only once. Copy the collector URL from the **Custom Collectors** page.
  4. On the Sentry's **Integrations** page, add a **Palo Alto Networks Cortex XSIAM HTTP Log Collector** connector with the collector URL and token.

Each detection is stored as an OCSF Detection Finding (class 2004). To check that findings arrive, run `dataset = dersec_sentry_raw | sort desc _time | limit 10` in the Query Builder.

DERSec also provides **Cortex XSIAM content for DERSec Sentry**, a separate download for this dataset: a parsing rule that sets each detection's time, a data model rule that maps detections to XDM, two correlation rules and two dashboards. Sentry customers download it from https://downloads.dersec.io (DERSec Sentry) and import it by hand, following the README inside. This pack does not need it.

## Running the playbooks automatically

**DERSec Sentry - Triage** runs **DERSec Sentry - High Severity Response** as a sub-playbook on High and Critical issues, including issues that its source activity check raises to High. Running Triage on each issue therefore runs both playbooks.

- **Cortex XSIAM:** enable the playbook trigger **DERSec Sentry - Triage**. It matches issues of the **DERSec Sentry Alert** type. Cortex XSIAM runs one playbook per issue, so do not also run **DERSec Sentry - High Severity Response** from another trigger or automation rule on the same issues.
- **Cortex XSOAR:** **DERSec Sentry - Triage** is the default playbook of the **DERSec Sentry Alert** type, so it runs on each fetched issue.

To run only the response, without triage, run **DERSec Sentry - High Severity Response** from the Work Plan, an automation rule, a pre-process rule or a job.

## Response playbook dependencies

**DERSec Sentry - High Severity Response** uses playbooks and scripts from the **Common Playbooks** and **Common Scripts** packs. Its ticket and block steps run only when a matching integration is enabled:

- Tickets: ServiceNow v2 or Jira V3. Without either, the playbook assigns a manual task to notify the OT on-call engineer.
- Blocking: any firewall integration supported by **Block IP - Generic v3**, and an External Dynamic List (for example, the Generic Export Indicators Service) that serves IP indicators with the tag set in the `BlockListTag` input (default `DERSec Sentry Block`).

Blocking waits for analyst approval unless the `AutoBlock` input is set to `True`.

## Support

This pack is supported by DER Security. For help, contact support@dersec.io or visit https://dersec.io.
